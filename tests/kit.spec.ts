import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  appendJsonl,
  ChallengeStore,
  checkVersionAlignment,
  createAppHtmlReader,
  createRootsResolver,
  decryptExportBundle,
  decryptFieldMap,
  EncryptedSecretMapStore,
  encryptExportBundle,
  encryptFieldMap,
  FileSecretVault,
  GLOBAL_PROJECT_KEY,
  isSecretEnvelope,
  JsonStateStore,
  matchDeepestAncestorKey,
  normalizeProjectKey,
  parseCliFlag,
  PolicyGrantStore,
  ProjectConfigStore,
  readJson,
  readJsonlTail,
  redactText,
  resolveDefaultPluginsDir,
  resolveModelProjectPath,
  resolvePluginDataDir,
  ResourceGrantStore,
  RotatingAuditLog,
  runPluginCli,
  setupGracefulShutdown,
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

  it('resolves plugin data dir with explicit > env > default precedence', () => {
    const dir = mkTmp();
    const envName = 'AGY_TEST_PLUGIN_DATA_DIR_XYZ';
    try {
      process.env[envName] = path.join(dir, 'from-env');
      expect(resolvePluginDataDir('demo', { dataDir: path.join(dir, 'explicit'), envVar: envName })).toBe(
        path.resolve(dir, 'explicit'),
      );
      expect(resolvePluginDataDir('demo', { envVar: envName })).toBe(path.resolve(dir, 'from-env'));
      delete process.env[envName];
      expect(resolvePluginDataDir('demo', { envVar: envName, baseDir: dir })).toBe(path.join(dir, 'demo'));
      expect(resolveDefaultPluginsDir(dir)).toBe(path.join(dir, '.gemini', 'config', 'plugins'));
    } finally {
      delete process.env[envName];
    }
  });
});

describe('grants', () => {
  it('resolves PolicyGrantStore deepest ancestor, wildcard, global, and prod restriction', () => {
    const dir = mkTmp();
    const store = new PolicyGrantStore(dir);
    expect(store.effectiveGrant('/work/app', 'staging')).toBe('ro');
    expect(store.effectiveGrant('/work/app', 'prod-db', { environment: 'prod' })).toBe('none');

    store.setGrant('/work', '*', 'ro');
    store.setGrant('/work', 'api', 'rw');
    store.setGrant('/work/app', 'api', 'deny');
    store.setGrant('*', 'prod-db', 'ro');

    expect(store.effectiveGrant('/work/app/sub', 'api')).toBe('none');
    expect(store.effectiveGrant('/work/other', 'api')).toBe('rw');
    expect(store.effectiveGrant('/work/other', 'db')).toBe('ro');
    expect(store.effectiveGrant('/unrelated', 'prod-db', { environment: 'production' })).toBe('ro');

    store.removeGrant('/work/app', 'api');
    expect(store.effectiveGrant('/work/app/sub', 'api')).toBe('rw');
  });

  it('resolves ResourceGrantStore per-resource deepest ancestor without sibling masking', () => {
    const dir = mkTmp();
    const store = new ResourceGrantStore(dir, { idField: 'connId' });
    store.grant('*', 'shared', 'ro');
    store.grant('/repo', 'db1', 'rw');
    store.grant('/repo/sub', 'db2', 'ro');

    // Child grant for db2 must NOT mask parent grant for db1
    expect(store.check('/repo/sub/pkg', 'db1')).toBe('rw');
    expect(store.check('/repo/sub/pkg', 'db2')).toBe('ro');
    expect(store.check('/repo/sub/pkg', 'shared')).toBe('ro');
    expect(store.check('/repo/sub/pkg', 'missing')).toBeUndefined();

    const effective = store.grantsFor('/repo/sub');
    expect(effective.find((g) => g.connId === 'db1')).toEqual({ connId: 'db1', mode: 'rw', scope: 'project' });
    expect(effective.find((g) => g.connId === 'shared')).toEqual({ connId: 'shared', mode: 'ro', scope: 'global' });

    store.removeResource('db1');
    expect(store.check('/repo/sub', 'db1')).toBeUndefined();
  });
});

describe('state', () => {
  it('persists JsonStateStore with sanitize, merge, and beforeSave hooks', () => {
    const dir = mkTmp();
    const store = new JsonStateStore<{ lang: 'zh' | 'en'; items: string[] }>(path.join(dir, 'ui-state.json'), {
      defaults: () => ({ lang: 'zh', items: [] }),
      sanitize: (raw) => ({
        lang: raw.lang === 'en' ? 'en' : 'zh',
        items: Array.isArray(raw.items) ? raw.items.slice(0, 2) : [],
      }),
      beforeSave: (next) => ({ ...next, items: next.items.slice(0, 2) }),
    });

    expect(store.get()).toEqual({ lang: 'zh', items: [] });
    store.patch({ lang: 'en', items: ['a', 'b', 'c'] });
    expect(store.get()).toEqual({ lang: 'en', items: ['a', 'b'] });
    store.update((cur) => ({ ...cur, items: ['x', ...cur.items] }));
    expect(store.get()).toEqual({ lang: 'en', items: ['x', 'a'] });
  });

  it('persists ProjectConfigStore keyed by normalized project path', () => {
    const dir = mkTmp();
    const store = new ProjectConfigStore<{ batchSize: number; mode: string }>(dir, {
      fileName: 'transfer-config.json',
      defaults: () => ({ batchSize: 1000, mode: 'insert' }),
    });

    expect(store.get('/proj/a')).toEqual({ batchSize: 1000, mode: 'insert' });
    store.patch('/proj/a/', { batchSize: 500 });
    expect(store.get('/proj/a')).toEqual({ batchSize: 500, mode: 'insert' });
    expect(store.listProjects()).toEqual([normalizeProjectKey('/proj/a')]);
    expect(store.delete('/proj/a')).toBe(true);
    expect(store.get('/proj/a')).toEqual({ batchSize: 1000, mode: 'insert' });
  });
});

describe('vault map & guard meta & cli alignment', () => {
  it('encrypts/decrypts field maps and migrates legacy plaintext in EncryptedSecretMapStore', () => {
    const dir = mkTmp();
    const file = path.join(dir, 'secrets.json');
    // Write legacy plaintext file
    writeJsonAtomic(file, { secrets: { legacy: { password: 'old-plain-password' } } });

    const store = new EncryptedSecretMapStore<{ password?: string; token?: string }>(dir, {
      aadPrefix: 'test-plugin',
    });
    expect(store.get('legacy')).toEqual({ password: 'old-plain-password' });

    store.set('fresh', { password: 'secret-1', token: 'tok-2' });
    expect(store.get('fresh')).toEqual({ password: 'secret-1', token: 'tok-2' });
    expect(store.get('legacy')).toEqual({ password: 'old-plain-password' });

    // Legacy entry must now be encrypted on disk
    const rawOnDisk = JSON.parse(fs.readFileSync(file, 'utf8')) as { secrets: Record<string, Record<string, unknown>> };
    expect(isSecretEnvelope(rawOnDisk.secrets.legacy.password)).toBe(true);
    expect(isSecretEnvelope(rawOnDisk.secrets.fresh.password)).toBe(true);

    const vault = new FileSecretVault(dir);
    const enc = encryptFieldMap(vault, { a: '1', b: undefined }, (f) => `ctx:${f}`);
    expect(Object.keys(enc)).toEqual(['a']);
    expect(decryptFieldMap(vault, { ...enc, legacy: 'plain' }, (f) => `ctx:${f}`)).toEqual({ a: '1', legacy: 'plain' });
  });

  it('returns metadata from ChallengeStore.consumeWithMeta and honors matchEmptyScope', () => {
    const store = new ChallengeStore<{ digest: string }>({ matchEmptyScope: true, sweepIntervalMs: 0 });
    const c1 = store.issue('payload-1', 'scope-a', { digest: 'abc' });
    expect(store.consumeWithMeta(c1.id, 'payload-1', 'scope-a')).toEqual({ ok: true, meta: { digest: 'abc' } });
    expect(store.consumeWithMeta(c1.id, 'payload-1', 'scope-a')).toEqual({ ok: false });

    const c2 = store.issue('payload-2', '');
    expect(store.consumeWithMeta(c2.id, 'payload-2', 'any-scope')).toEqual({ ok: true });
  });

  it('validates version alignment across package.json, plugin.json, lockfile, and tag', () => {
    const dir = mkTmp();
    writeJsonAtomic(path.join(dir, 'package.json'), { name: 'demo', version: '1.2.0' });
    writeJsonAtomic(path.join(dir, 'plugin.json'), { name: 'demo', version: '1.2.0' });
    writeJsonAtomic(path.join(dir, 'package-lock.json'), {
      name: 'demo',
      version: '1.2.0',
      packages: { '': { version: '1.2.0' } },
    });
    expect(checkVersionAlignment({ rootDir: dir, expectedTag: 'v1.2.0' }).ok).toBe(true);
    expect(checkVersionAlignment({ rootDir: dir, expectedTag: 'v1.2.1' }).ok).toBe(false);

    writeJsonAtomic(path.join(dir, 'plugin.json'), { name: 'demo', version: '1.1.0' });
    const bad = checkVersionAlignment({ rootDir: dir });
    expect(bad.ok).toBe(false);
    expect(bad.errors[0]).toContain('plugin.json');
  });

  it('rejects withFileLock when lock is actively held by live PID beyond timeout', async () => {
    const dir = mkTmp();
    const target = path.join(dir, 'state.json');
    let releaseOuter!: () => void;
    const outerHeld = new Promise<void>((r) => {
      releaseOuter = r;
    });
    let acquiredOuter!: () => void;
    const outerReady = new Promise<void>((r) => {
      acquiredOuter = r;
    });

    const p1 = withFileLock(
      target,
      async () => {
        acquiredOuter();
        await outerHeld;
        return 'first';
      },
      { timeoutMs: 2000, staleMs: 60_000 },
    );

    await outerReady;
    await expect(
      withFileLock(target, () => 'second', { timeoutMs: 120, retryMs: 20, staleMs: 60_000 }),
    ).rejects.toThrow(/lock/i);

    releaseOuter();
    expect(await p1).toBe('first');
  });

  it('escapes HTML special chars in fallback app HTML and handles missing roots capability', async () => {
    const dir = mkTmp();
    const evilPath = path.join(dir, '<img src=x>', 'index.html');
    const envVar = 'AGY_TEST_HTML_OVERRIDE_XYZ';
    const overrideHtml = path.join(dir, 'override.html');
    fs.writeFileSync(overrideHtml, '<html>override</html>', 'utf8');
    try {
      const reader = createAppHtmlReader(evilPath, envVar, 'Test <App>');
      const fallback = reader();
      expect(fallback).not.toContain('<img src=x>');
      expect(fallback).toContain('&lt;App&gt;');

      process.env[envVar] = overrideHtml;
      expect(reader()).toBe('<html>override</html>');
    } finally {
      delete process.env[envVar];
    }

    const noRootsResolver = createRootsResolver({
      getClientCapabilities: () => ({}),
      listRoots: async () => {
        throw new Error('should not be called');
      },
    });
    expect(await noRootsResolver.getRoots()).toEqual([]);

    const timeoutResolver = createRootsResolver(
      {
        getClientCapabilities: () => ({ roots: {} }),
        listRoots: () => new Promise(() => {}),
      },
      { timeoutMs: 50 },
    );
    expect(await timeoutResolver.getRoots()).toEqual([]);
  });

  it('runs setupGracefulShutdown disposer idempotently once', async () => {
    let calls = 0;
    const unregister = setupGracefulShutdown(
      async () => {
        calls += 1;
      },
      { exitProcess: false, timeoutMs: 500 },
    );
    process.emit('SIGTERM', 'SIGTERM');
    process.emit('SIGINT', 'SIGINT');
    await new Promise((r) => setTimeout(r, 30));
    unregister();
    expect(calls).toBe(1);
  });

  it('supports runPluginCli atomic install --no-deps, status, --link, and uninstall', () => {
    const dir = mkTmp();
    const pkgRoot = path.join(dir, 'pkg');
    const targetDir = path.join(dir, 'plugins', 'demo-plugin');
    fs.mkdirSync(path.join(pkgRoot, 'dist', 'mcp'), { recursive: true });
    fs.mkdirSync(path.join(pkgRoot, 'dist', 'app'), { recursive: true });
    writeJsonAtomic(path.join(pkgRoot, 'package.json'), { name: 'demo-plugin', version: '1.2.0' });
    writeJsonAtomic(path.join(pkgRoot, 'plugin.json'), { name: 'demo-plugin', version: '1.2.0' });
    fs.writeFileSync(path.join(pkgRoot, 'dist', 'mcp', 'server.js'), '// server', 'utf8');
    fs.writeFileSync(path.join(pkgRoot, 'dist', 'app', 'index.html'), '<html>ok</html>', 'utf8');

    const cfg = {
      pluginName: 'demo-plugin',
      displayName: 'Demo Plugin',
      tagline: 'Test plugin',
      pkgRoot,
      bundleEntries: ['dist', 'plugin.json', 'package.json'],
    };

    runPluginCli(cfg, ['install', '--no-deps', '--target', targetDir]);
    expect(fs.existsSync(path.join(targetDir, 'dist', 'mcp', 'server.js'))).toBe(true);
    expect(fs.existsSync(path.join(targetDir, 'plugin.json'))).toBe(true);

    // Re-install atomically swaps over existing directory
    fs.writeFileSync(path.join(pkgRoot, 'dist', 'app', 'index.html'), '<html>v2</html>', 'utf8');
    runPluginCli(cfg, ['install', '--no-deps', '--target', targetDir]);
    expect(fs.readFileSync(path.join(targetDir, 'dist', 'app', 'index.html'), 'utf8')).toBe('<html>v2</html>');

    // Status & uninstall work cleanly
    runPluginCli(cfg, ['status', '--target', targetDir]);
    runPluginCli(cfg, ['uninstall', '--target', targetDir]);
    expect(fs.existsSync(targetDir)).toBe(false);

    // Link mode creates symlink / junction
    runPluginCli(cfg, ['install', '--link', '--target', targetDir]);
    expect(fs.lstatSync(targetDir).isSymbolicLink()).toBe(true);
    runPluginCli(cfg, ['uninstall', '--target', targetDir]);
    expect(fs.existsSync(targetDir)).toBe(false);
  });
});
