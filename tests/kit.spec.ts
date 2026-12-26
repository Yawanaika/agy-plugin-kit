import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  appendJsonl,
  ChallengeStore,
  createAppHtmlReader,
  createRootsResolver,
  decryptExportBundle,
  encryptExportBundle,
  FileSecretVault,
  GLOBAL_PROJECT_KEY,
  isSecretEnvelope,
  matchDeepestAncestorKey,
  normalizeProjectKey,
  parseCliFlag,
  readJson,
  readJsonlTail,
  redactText,
  resolveModelProjectPath,
  RotatingAuditLog,
  truncateUtf8,
  withFileLock,
  writeJsonAtomic,
} from '../src/index.js';

const tempDirs: string[] = [];

function mkTmp(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-plugin-kit-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('io', () => {
  it('writes JSON atomically and backs up corrupt JSON on read', () => {
    const dir = mkTmp();
    const file = path.join(dir, 'state.json');
    writeJsonAtomic(file, { hello: 'world', n: 42 });
    expect(readJson(file, { hello: '', n: 0 })).toEqual({ hello: 'world', n: 42 });

    // Corrupt file -> moved aside to .corrupt.*.bak instead of silently destroyed
    fs.writeFileSync(file, '{broken json', 'utf8');
    expect(readJson(file, { fallback: true })).toEqual({ fallback: true });
    const entries = fs.readdirSync(dir);
    expect(entries.some((e) => e.startsWith('state.json.corrupt.') && e.endsWith('.bak'))).toBe(true);
  });

  it('rotates JSONL and reads filtered tail in reverse chunks', () => {
    const dir = mkTmp();
    const logFile = path.join(dir, 'audit.jsonl');

    // Write 120 lines and test filtered reverse tail
    for (let i = 0; i < 120; i += 1) {
      appendJsonl(logFile, { id: i, proj: i % 10 === 0 ? 'projA' : 'projB', msg: 'x'.repeat(200) }, { maxBytes: 0 });
    }
    const filtered = readJsonlTail<{ id: number; proj: string }>(logFile, {
      limit: 5,
      filter: (r) => r.proj === 'projA',
      chunkBytes: 4096,
    });
    expect(filtered.map((r) => r.id)).toEqual([70, 80, 90, 100, 110]);

    // Test size rotation
    const rotFile = path.join(dir, 'rot.jsonl');
    for (let i = 0; i < 15; i += 1) {
      appendJsonl(rotFile, { i, payload: 'a'.repeat(120) }, { maxBytes: 600 });
    }
    expect(fs.existsSync(`${rotFile}.1`)).toBe(true);
    expect(fs.statSync(rotFile).size).toBeLessThan(600);
  });

  it('serializes critical sections with withFileLock and cleans stale locks', async () => {
    const dir = mkTmp();
    const lockFile = path.join(dir, '.op.lock');
    const order: string[] = [];

    await Promise.all([
      withFileLock(lockFile, async () => {
        order.push('a-start');
        await new Promise((r) => setTimeout(r, 40));
        order.push('a-end');
      }),
      withFileLock(lockFile, async () => {
        order.push('b-start');
        await new Promise((r) => setTimeout(r, 10));
        order.push('b-end');
      }),
    ]);

    expect(order[0] === 'a-start' ? order : ['a-start', 'a-end', 'b-start', 'b-end']).toEqual(
      order[0] === 'a-start' ? ['a-start', 'a-end', 'b-start', 'b-end'] : ['a-start', 'a-end', 'b-start', 'b-end'],
    );
    expect(fs.existsSync(lockFile)).toBe(false);

    // Stale lock recovery
    fs.writeFileSync(lockFile, 'stale', 'utf8');
    const oldTime = new Date(Date.now() - 10_000);
    fs.utimesSync(lockFile, oldTime, oldTime);
    const val = await withFileLock(lockFile, () => 'recovered', { staleMs: 1000 });
    expect(val).toBe('recovered');
  });
});

describe('vault', () => {
  it('encrypts/decrypts with AAD binding and detects tampering', () => {
    const dir = mkTmp();
    const vault = new FileSecretVault(dir);
    const env = vault.encrypt('s3cr3t-pass!', 'conn:db1:password');
    expect(isSecretEnvelope(env)).toBe(true);
    expect(vault.decrypt(env, 'conn:db1:password')).toBe('s3cr3t-pass!');
    expect(() => vault.decrypt(env, 'conn:db2:password')).toThrow(/decrypted/i);
  });

  it('encrypts/decrypts export bundles with scrypt-v2 and validates passphrase & parameters', () => {
    expect(() => encryptExportBundle({ a: 1 }, 'short')).toThrow(/at least 8/i);
    const bundle = encryptExportBundle({ hosts: ['web-1'] }, 'StrongPassphrase123!', {
      format: 'agy-sshtool-export-v1',
    });
    expect(bundle.kdf).toBe('scrypt-v2');
    const out = decryptExportBundle<{ hosts: string[] }>(bundle, 'StrongPassphrase123!', {
      expectedFormat: 'agy-sshtool-export-v1',
    });
    expect(out).toEqual({ hosts: ['web-1'] });
    expect(() => decryptExportBundle(bundle, 'WrongPassphrase123!')).toThrow(/decrypt/i);
    expect(() => decryptExportBundle({ ...bundle, iv: 'AAAA' }, 'StrongPassphrase123!')).toThrow(/malformed/i);
  });
});

describe('redact & audit', () => {
  it('redacts tokens, URLs, SQL/shell passwords, and PEM keys', () => {
    const raw = [
      'MYSQL_PWD=supersecret mysql -u root',
      "ALTER USER 'app'@'%' IDENTIFIED BY 'DbPass123!'",
      'curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def" https://admin:p4ss@example.com/api',
      'echo mypass | sudo -S systemctl restart nginx',
      'ghp_1234567890abcdefghij1234567890abcd',
      '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----',
    ].join('\n');

    const clean = redactText(raw, ['extra-token-xyz']);
    expect(clean).not.toContain('supersecret');
    expect(clean).not.toContain('DbPass123!');
    expect(clean).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(clean).not.toContain(':p4ss@');
    expect(clean).not.toContain('mypass');
    expect(clean).not.toContain('ghp_1234567890');
    expect(clean).not.toContain('MIIEpAIBAAKCAQEA');
  });

  it('appends redacted entries and queries with RotatingAuditLog', () => {
    const dir = mkTmp();
    const audit = new RotatingAuditLog<{ ts: number; command: string; alias: string }>(path.join(dir, 'audit.jsonl'));
    audit.append({ ts: 1, alias: 'web1', command: 'PGPASSWORD=topsecret psql -c "SELECT 1"' });
    const rows = audit.tail(10);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.command).not.toContain('topsecret');
    expect(rows[0]!.command).toContain('[REDACTED]');
  });
});

describe('guard ChallengeStore', () => {
  it('enforces scope binding, one-time consumption, expiry, and capacity bounds', () => {
    let now = 1_000_000;
    const store = new ChallengeStore({ ttlMs: 5000, maxEntries: 16, sweepIntervalMs: 0, now: () => now });
    const ch = store.issue('DROP TABLE users', 'proj1:conn1');

    // Wrong scope fails and consumes challenge
    expect(store.consume(ch.id, 'DROP TABLE users', 'proj2:conn1')).toBe(false);
    // Replay fails
    expect(store.consume(ch.id, 'DROP TABLE users', 'proj1:conn1')).toBe(false);

    const ch2 = store.issue('rm -rf /tmp/x', 'proj1:web1');
    expect(store.consume(ch2.id, 'rm -rf /tmp/x', 'proj1:web1')).toBe(true);
    expect(store.consume(ch2.id, 'rm -rf /tmp/x', 'proj1:web1')).toBe(false);

    const ch3 = store.issue('TRUNCATE logs', 'proj1:conn1');
    now += 6000;
    expect(store.consume(ch3.id, 'TRUNCATE logs', 'proj1:conn1')).toBe(false);

    // Capacity bound
    for (let i = 0; i < 30; i += 1) {
      store.issue(`cmd-${i}`, 'scope');
    }
    expect(store.size).toBe(16);
    store.dispose();
  });
});

describe('mcp helpers', () => {
  it('parses CLI flags and ignores unexpanded placeholders', () => {
    expect(parseCliFlag(['--data-dir=${PLUGIN_DATA}'], '--data-dir')).toBeUndefined();
    expect(parseCliFlag(['--data-dir=/tmp/agy'], '--data-dir')).toBe('/tmp/agy');
    expect(parseCliFlag(['--data-dir', '/tmp/agy2'], '--data-dir')).toBe('/tmp/agy2');
  });

  it('normalizes project keys, matches deepest ancestor, and converges subpaths to active root', () => {
    expect(normalizeProjectKey('')).toBe('');
    expect(normalizeProjectKey('*')).toBe(GLOBAL_PROJECT_KEY);
    expect(normalizeProjectKey('C:\\Users\\Alice\\Proj\\', { platform: 'win32' })).toBe('c:/users/alice/proj');

    const keys = ['/workspace', '/workspace/app', '/workspace/app-other'];
    expect(matchDeepestAncestorKey(keys, '/workspace/app/src/index.ts', { realpath: false })).toBe('/workspace/app');
    expect(matchDeepestAncestorKey(keys, '/workspace/app-other/a.ts', { realpath: false })).toBe('/workspace/app-other');
    expect(matchDeepestAncestorKey(keys, '/other/dir', { realpath: false })).toBeUndefined();

    // Subpath under active root converges to root itself so root-level ro/deny cannot be bypassed
    expect(resolveModelProjectPath('/workspace/app/src/sub', ['/workspace/app'])).toBe(
      normalizeProjectKey('/workspace/app'),
    );
    // Out-of-root spoof falls back to primary root
    expect(resolveModelProjectPath('/etc', ['/workspace/app'])).toBe(normalizeProjectKey('/workspace/app'));
    // No roots prefers envProject / fallbackActive over untrusted requested
    expect(
      resolveModelProjectPath('/spoof', [], {
        envProject: '/trusted/env',
        fallbackActive: '/trusted/ui',
      }),
    ).toBe(normalizeProjectKey('/trusted/env'));
  });

  it('caches roots with TTL and avoids repeated RPC calls', async () => {
    let calls = 0;
    const sampleUri = pathToFileURL(path.resolve('/tmp/my-proj')).href;
    const resolver = createRootsResolver(
      {
        getClientCapabilities: () => ({ roots: {} }),
        listRoots: async () => {
          calls += 1;
          return { roots: [{ uri: sampleUri }] };
        },
      },
      { ttlMs: 5000 },
    );

    const r1 = await resolver.getRoots();
    const r2 = await resolver.getRoots();
    expect(calls).toBe(1);
    expect(r1).toHaveLength(1);
    expect(r1).toEqual(r2);

    resolver.invalidate();
    await resolver.getRoots();
    expect(calls).toBe(2);
  });

  it('caches HTML by mtime and escapes fallback path', () => {
    const dir = mkTmp();
    const htmlPath = path.join(dir, 'index.html');
    const reader = createAppHtmlReader(htmlPath, 'AGY_TEST_HTML_NONE', 'Test App');
    expect(reader()).toContain('Test App UI not built');

    fs.writeFileSync(htmlPath, '<html>v1</html>', 'utf8');
    expect(reader()).toBe('<html>v1</html>');
    fs.writeFileSync(htmlPath, '<html>v2-longer</html>', 'utf8');
    expect(reader()).toBe('<html>v2-longer</html>');
  });

  it('truncates UTF-8 without splitting multi-byte characters', () => {
    const text = '你好世界🚀hello';
    const res = truncateUtf8(text, 7); // '你好' is 6 bytes, '世' starts at byte 6..9
    expect(res.truncated).toBe(true);
    expect(res.text).toBe('你好');
    expect(res.text).not.toContain('\uFFFD');
  });
});
