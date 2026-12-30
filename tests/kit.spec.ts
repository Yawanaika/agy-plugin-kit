import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '@modelcontextprotocol/ext-apps';
import {
  appendJsonl,
  ChallengeStore,
  checkVersionAlignment,
  createAppErr,
  createAppHtmlReader,
  createAppOk,
  createModelJsonResult,
  createRootsResolver,
  decryptExportBundle,
  decryptExportBundleAsync,
  decryptFieldMap,
  EncryptedSecretMapStore,
  encryptExportBundle,
  encryptExportBundleAsync,
  encryptFieldMap,
  ensureDir,
  FileSecretVault,
  GLOBAL_PROJECT_KEY,
  isSecretEnvelope,
  JsonStateStore,
  matchDeepestAncestorKey,
  normalizeProjectKey,
  parseCliFlag,
  PluginError,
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
import { AgyAppBridge } from '../src/bridge.js';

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

    expect([
      ['a-start', 'a-end', 'b-start', 'b-end'],
      ['b-start', 'b-end', 'a-start', 'a-end'],
    ]).toContainEqual(order);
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
    // Windows-style historical grant path evaluated on POSIX must not resolve relative to process.cwd()
    expect(normalizeProjectKey('C:\\Users\\Alice\\Workspace')).toBe('c:/users/alice/workspace');
    expect(normalizeProjectKey('c:/users/alice/workspace/subapp')).toBe('c:/users/alice/workspace/subapp');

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
      withFileLock(target, () => 'second', { timeoutMs: 120, pollMs: 20, staleMs: 60_000 }),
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

describe('v1.2.x security & correctness regressions', () => {
  it('preserves multi-byte UTF-8 across chunk boundaries in readJsonlTail and backfills rotated audit logs', () => {
    const dir = mkTmp();
    const logFile = path.join(dir, 'utf8.jsonl');
    // Write enough Chinese + emoji records so 4096-byte chunk boundaries cut across multi-byte sequences
    for (let i = 0; i < 80; i += 1) {
      appendJsonl(logFile, { i, msg: `审计记录_${i}_中文内容🚀…${'测'.repeat(40)}` }, { maxBytes: 0 });
    }
    const tail = readJsonlTail<{ i: number; msg: string }>(logFile, { limit: 60, chunkBytes: 4096 });
    expect(tail).toHaveLength(60);
    for (const row of tail) {
      expect(row.msg).not.toContain('\uFFFD');
      expect(row.msg).toContain(`审计记录_${row.i}_中文内容🚀…`);
    }

    // RotatingAuditLog backfills from .1 when active file just rotated
    const rotAudit = new RotatingAuditLog<{ id: number; command: string }>(path.join(dir, 'rot-audit.jsonl'), {
      maxBytes: 400,
      maxFieldLength: 5,
    });
    for (let i = 0; i < 12; i += 1) {
      rotAudit.append({ id: i, command: `abcd🚀xyz-${i}` });
    }
    const combined = rotAudit.tail(6);
    expect(combined.length).toBeGreaterThanOrEqual(4);
    // Surrogate pair should not be split into a lone high surrogate
    expect(combined[combined.length - 1]!.command).toBe('abcd…');
  });

  it('prevents stale holder from deleting a newly acquired file lock', async () => {
    const dir = mkTmp();
    const lockFile = path.join(dir, '.race.lock');
    // Simulate another holder replacing the lock while an outer holder is running
    let releaseOuter!: () => void;
    const outerDone = new Promise<void>((r) => {
      releaseOuter = r;
    });
    let acquiredOuter!: () => void;
    const outerReady = new Promise<void>((r) => {
      acquiredOuter = r;
    });

    const p1 = withFileLock(
      lockFile,
      async () => {
        acquiredOuter();
        await outerDone;
      },
      { staleMs: 0 },
    );
    await outerReady;
    // Externally replace lock with another owner's token
    fs.writeFileSync(lockFile, JSON.stringify({ pid: process.pid, token: 'other-owner', ts: Date.now() }) + '\n');
    releaseOuter();
    await p1;
    // Outer holder's finally MUST NOT delete the other owner's lock
    expect(fs.existsSync(lockFile)).toBe(true);
    expect(JSON.parse(fs.readFileSync(lockFile, 'utf8')).token).toBe('other-owner');
  });

  it('blocks Object.prototype bypasses in PolicyGrantStore, ResourceGrantStore, and EncryptedSecretMapStore', () => {
    const dir = mkTmp();
    const pStore = new PolicyGrantStore(dir);
    pStore.setGrant('/work', 'real-host', 'rw');
    expect(pStore.effectiveGrant('/work', 'toString', { environment: 'prod' })).toBe('none');
    expect(pStore.effectiveGrant('/work', 'constructor', { environment: 'prod' })).toBe('none');
    expect(pStore.effectiveGrant('/work', '  real-host  ')).toBe('rw');
    pStore.setGrant('/work', '__proto__', 'deny');
    expect(pStore.effectiveGrant('/work', '__proto__')).toBe('none');

    const rStore = new ResourceGrantStore(path.join(dir, 'res-grants.json'), { idField: 'connId' });
    writeJsonAtomic(rStore.filePath, {
      grants: {
        toString: [{ connId: 'db1', mode: 'ro', grantedAt: '2026-01-01T00:00:00Z' }],
        '/proj': [
          { connId: 'db1', mode: 'bad-mode', grantedAt: '2026-01-01T00:00:00Z' },
          { connId: 'db1', mode: 'rw', grantedAt: '2026-01-01T00:00:00Z' },
        ],
      },
    });
    expect(rStore.check('/proj', 'db1')).toBe('rw');

    const sStore = new EncryptedSecretMapStore<{ password?: string }>(path.join(dir, 'sec.json'), {
      aadPrefix: 'kit-test',
    });
    sStore.set('__proto__', { password: 'proto-secret' });
    expect(sStore.get('__proto__')).toEqual({ password: 'proto-secret' });
    sStore.set('host:5432', { password: 'colon-secret' });
    expect(sStore.get('host:5432')).toEqual({ password: 'colon-secret' });
    sStore.delete('toString');
    expect(sStore.get('host:5432')).toEqual({ password: 'colon-secret' });
  });

  it('canonicalizes non-existent subpaths under symlinked dirs and fails closed when no roots', async () => {
    const dir = mkTmp();
    const realSub = path.join(dir, 'real-root');
    const linkSub = path.join(dir, 'link-root');
    fs.mkdirSync(realSub, { recursive: true });
    fs.symlinkSync(realSub, linkSub, process.platform === 'win32' ? 'junction' : 'dir');

    const normReal = normalizeProjectKey(path.join(realSub, 'future', 'nested'));
    const normLink = normalizeProjectKey(path.join(linkSub, 'future', 'nested'));
    expect(normLink).toBe(normReal);

    // Default fail-closed when roots are empty and no trusted env/fallback is configured
    expect(resolveModelProjectPath('/spoof/project', [])).toBe(GLOBAL_PROJECT_KEY);
    expect(resolveModelProjectPath('/allowed/project', [], { trustRequestedWhenNoRoots: true })).toBe(
      normalizeProjectKey('/allowed/project'),
    );

    // Roots resolver retains last known roots on transient timeout
    let call = 0;
    const sampleUri = pathToFileURL(realSub).href;
    const resolver = createRootsResolver(
      {
        getClientCapabilities: () => ({ roots: {} }),
        listRoots: () => {
          call += 1;
          if (call === 1) return Promise.resolve({ roots: [{ uri: sampleUri }] });
          return new Promise(() => {}); // hang on refresh
        },
      },
      { ttlMs: 1, timeoutMs: 30 },
    );
    const initial = await resolver.getRoots();
    expect(initial).toEqual([normalizeProjectKey(realSub)]);
    await new Promise((r) => setTimeout(r, 10));
    const retained = await resolver.getRoots();
    expect(retained).toEqual(initial);
  });

  it('redacts password-only URLs, prefixed env vars, quoted curl -u, SQL escaped quotes, and mysql -p', () => {
    const raw = [
      'redis://:redisPass99@127.0.0.1:6379/0',
      'POSTGRES_PASSWORD=pgSec! OPENAI_API_KEY=tok123456 WEBDAV_PASSWORD="wd\\"pass"',
      'curl -u "admin:curlSec1" https://example.com',
      'curl --user=bob:curlSec2 https://example.com',
      "ALTER USER 'u' IDENTIFIED BY 'foo''SecretTail'",
      'mysql -u root -pMySqlPass99 db',
      'AUTH default myRedisAuthPass',
    ].join('\n');
    const clean = redactText(raw);
    for (const leaked of ['redisPass99', 'pgSec!', 'tok123456', 'wd\\"pass', 'curlSec1', 'curlSec2', 'SecretTail', 'MySqlPass99', 'myRedisAuthPass']) {
      expect(clean).not.toContain(leaked);
    }
  });

  it('rejects unknown KDFs, supports async export bundle round-trip, and rejects undefined payload', async () => {
    expect(() => encryptExportBundle(undefined, 'StrongPass123!')).toThrow(/undefined/i);
    const bundle = await encryptExportBundleAsync({ ok: true }, 'StrongPass123!', { format: 'test-v1' });
    expect(await decryptExportBundleAsync(bundle, 'StrongPass123!', { expectedFormat: 'test-v1' })).toEqual({ ok: true });
    expect(() => decryptExportBundle({ ...bundle, kdf: 'scrypt-v99' }, 'StrongPass123!')).toThrow(/KDF/i);

    const dir = mkTmp();
    const vault = new FileSecretVault(dir);
    const env = vault.encrypt('val', 'ctx');
    expect(vault.decrypt(env, 'ctx')).toBe('val');
    vault.dispose();
    expect(() => vault.decrypt('not-an-envelope' as never, 'ctx')).toThrow(/malformed/i);
  });

  it('rejects --target= empty value, supports headless CLI, and reports corrupt JSON in checkVersionAlignment', () => {
    const dir = mkTmp();
    const pkgRoot = path.join(dir, 'pkg');
    const targetDir = path.join(dir, 'plugins', 'headless');
    fs.mkdirSync(path.join(pkgRoot, 'dist', 'mcp'), { recursive: true });
    writeJsonAtomic(path.join(pkgRoot, 'package.json'), { name: 'headless', version: '1.0.0' });
    fs.writeFileSync(path.join(pkgRoot, 'dist', 'mcp', 'server.js'), '// headless', 'utf8');

    const exitSpy = vi.spyOn(process, 'exit').mockImplementation((() => {
      throw new Error('CLI_EXIT');
    }) as never);
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      expect(() =>
        runPluginCli(
          {
            pluginName: 'headless',
            displayName: 'Headless',
            tagline: 'Headless test',
            pkgRoot,
            bundleEntries: ['dist', 'package.json'],
            appHtmlRel: null,
          },
          ['uninstall', '--target='],
        ),
      ).toThrow('CLI_EXIT');
      expect(
        () =>
          runPluginCli(
            {
              pluginName: 'headless',
              displayName: 'Headless',
              tagline: 'Headless test',
              pkgRoot,
              bundleEntries: ['dist', 'package.json'],
              appHtmlRel: null,
              extraCommands: {},
            },
            ['toString'],
          ),
      ).toThrow('CLI_EXIT');
    } finally {
      exitSpy.mockRestore();
      errSpy.mockRestore();
    }

    // Headless install succeeds without dist/app/index.html
    runPluginCli(
      {
        pluginName: 'headless',
        displayName: 'Headless',
        tagline: 'Headless test',
        pkgRoot,
        bundleEntries: ['dist', 'package.json'],
        appHtmlRel: null,
      },
      ['install', '--no-deps', '--target', targetDir],
    );
    expect(fs.existsSync(path.join(targetDir, 'dist', 'mcp', 'server.js'))).toBe(true);

    // Corrupt package.json returns structured error instead of throwing
    fs.writeFileSync(path.join(dir, 'package.json'), '{bad', 'utf8');
    const res = checkVersionAlignment({ rootDir: dir, requirePluginJson: false });
    expect(res.ok).toBe(false);
    expect(res.errors[0]).toContain('Failed to parse package.json');

    // Shared MCP helpers
    const okRes = createAppOk({ count: 3 });
    expect(okRes.structuredContent).toEqual({ ok: true, data: { count: 3 } });
    const errRes = createAppErr('BAD_REQ', 'oops');
    expect(errRes.isError).toBe(true);
    const modelRes = createModelJsonResult({ msg: '你好'.repeat(20) }, { maxBytes: 24 });
    expect(modelRes.content[0]!.text).toContain('truncated');
    expect(new PluginError('E_TEST', 'boom').code).toBe('E_TEST');
  });

  it('handles non-envelope JSON responses and serialized context mutations in AgyAppBridge', async () => {
    const bridge = new AgyAppBridge<{ ready: boolean }>({
      name: 'TestApp',
      version: '1.0.0',
      isInitialState: (sc): sc is { ready: boolean } => sc.ready === true,
      maxContextItems: 0, // should clamp to >= 1
    });

    const updates: unknown[] = [];
    let failNextUpdate = false;
    const fakeApp = {
      getHostCapabilities: () => ({ updateModelContext: true, message: true, openLinks: true }),
      getHostContext: () => ({ theme: 'dark' }),
      callServerTool: async ({ name }: { name: string }) => {
        if (name === 'primitive') return { content: [{ type: 'text', text: 'null' }], isError: false };
        if (name === 'envelope') return { content: [{ type: 'text', text: '{"ok":true,"data":{"x":1}}' }] };
        return { content: [{ type: 'text', text: '[1,2,3]' }], isError: false };
      },
      updateModelContext: async (arg: unknown) => {
        if (failNextUpdate) {
          failNextUpdate = false;
          throw new Error('sync failed');
        }
        updates.push(arg);
      },
      close: async () => {},
    };
    (bridge as unknown as { app: unknown; connected: boolean }).app = fakeApp;
    (bridge as unknown as { app: unknown; connected: boolean }).connected = true;

    expect(await bridge.callTool('primitive', {})).toEqual({ ok: true, data: null, error: undefined });
    expect(await bridge.callTool('envelope', {})).toEqual({ ok: true, data: { x: 1 } });
    expect(await bridge.callTool('array', {})).toEqual({ ok: true, data: [1, 2, 3], error: undefined });

    const r1 = await bridge.attachContext('A', 'text-a');
    expect(r1).toBe('attached');
    expect(bridge.getContextItems()).toHaveLength(1);
    const r2 = await bridge.attachContext('B', 'text-b');
    expect(r2).toBe('attached');
    // Clamped to 1 item
    expect(bridge.getContextItems().map((x) => x.label)).toEqual(['B']);

    // Failed removeContextItem rolls back state
    failNextUpdate = true;
    await bridge.removeContextItem('B');
    expect(bridge.getContextItems().map((x) => x.label)).toEqual(['B']);

    await bridge.disconnect();
    expect(await bridge.callTool('envelope', {})).toMatchObject({ ok: false, code: 'NOT_CONNECTED' });
  });

  it('guards truncateUtf8 against NaN/fractional limits and parseCliFlag against subsequent flags', () => {
    expect(truncateUtf8('你好世界', 4.7).text).toBe('你');
    expect(truncateUtf8('你好世界', Number.NaN).text).toBe('');
    expect(parseCliFlag(['--data-dir', '--verbose'], '--data-dir')).toBeUndefined();
    expect(parseCliFlag(['--data-dir=${PLUGIN_DATA}/sub'], '--data-dir')).toBeUndefined();
  });
});

describe('v1.2.3+ security, concurrency, and performance regressions', () => {
  it('hardens withFileLock against symlinks, staleMs<=0, and concurrent stale reaping races', async () => {
    const dir = mkTmp();

    // Dangling symlink must throw explicitly instead of looping indefinitely
    const danglingLink = path.join(dir, 'dangling.lock');
    fs.symlinkSync(path.join(dir, 'nonexistent-target'), danglingLink);
    await expect(
      withFileLock(danglingLink, () => 'never', { timeoutMs: 200, pollMs: 10 }),
    ).rejects.toThrow(/symbolic link/i);

    // staleMs <= 0 must NOT reap a live holder's lock by age
    const liveLock = path.join(dir, 'live.lock');
    let releaseLive!: () => void;
    const liveGate = new Promise<void>((r) => {
      releaseLive = r;
    });
    let liveReady!: () => void;
    const liveReadyP = new Promise<void>((r) => {
      liveReady = r;
    });
    const holder = withFileLock(
      liveLock,
      async () => {
        liveReady();
        await liveGate;
        return 'held';
      },
      { staleMs: 0, timeoutMs: 2000 },
    );
    await liveReadyP;
    await expect(
      withFileLock(liveLock, () => 'steal', { staleMs: 0, timeoutMs: 80, pollMs: 15 }),
    ).rejects.toThrow(/Timed out/i);
    releaseLive();
    expect(await holder).toBe('held');

    // Dead PID lock IS reaped even when staleMs === 0
    const deadLock = path.join(dir, 'dead.lock');
    fs.writeFileSync(deadLock, JSON.stringify({ pid: 999_999_999, token: 'dead-tok', ts: Date.now() }) + '\n');
    expect(await withFileLock(deadLock, () => 'reaped-dead', { staleMs: 0, timeoutMs: 1000 })).toBe('reaped-dead');
    expect(fs.existsSync(`${deadLock}.reap`)).toBe(false);

    // Multiple contenders racing to reap the same expired stale lock must still serialize cleanly
    const raceLock = path.join(dir, 'race-stale.lock');
    fs.writeFileSync(raceLock, JSON.stringify({ pid: process.pid, token: 'old-tok', ts: Date.now() - 20_000 }) + '\n');
    const oldTime = new Date(Date.now() - 20_000);
    fs.utimesSync(raceLock, oldTime, oldTime);

    let inFlight = 0;
    let maxOverlap = 0;
    const results = await Promise.all(
      [1, 2, 3, 4].map((n) =>
        withFileLock(
          raceLock,
          async () => {
            inFlight += 1;
            maxOverlap = Math.max(maxOverlap, inFlight);
            await new Promise((r) => setTimeout(r, 25));
            inFlight -= 1;
            return n;
          },
          { staleMs: 500, timeoutMs: 5000, pollMs: 15 },
        ),
      ),
    );
    expect(results.sort()).toEqual([1, 2, 3, 4]);
    expect(maxOverlap).toBe(1);
    expect(fs.existsSync(raceLock)).toBe(false);
    expect(fs.existsSync(`${raceLock}.reap`)).toBe(false);
  });

  it('validates appendJsonl serialization, guards rotation, preserves existing dir modes, and bounds readJsonlTail', () => {
    const dir = mkTmp();
    const logFile = path.join(dir, 'strict.jsonl');

    // Non-JSON-serializable values must throw without creating the file
    expect(() => appendJsonl(logFile, undefined)).toThrow(/undefined/i);
    expect(() => appendJsonl(logFile, () => 'fn')).toThrow(/not JSON-serializable/i);
    expect(() => appendJsonl(logFile, Symbol('s'))).toThrow(/not JSON-serializable/i);
    expect(fs.existsSync(logFile)).toBe(false);

    // Rotation leaves no stray .rot.lock
    for (let i = 0; i < 10; i += 1) {
      appendJsonl(logFile, { i, data: 'x'.repeat(100) }, { maxBytes: 400 });
    }
    expect(fs.existsSync(`${logFile}.1`)).toBe(true);
    expect(fs.existsSync(`${logFile}.rot.lock`)).toBe(false);

    // ensureDir must NOT silently tighten permissions of an already-existing directory
    if (process.platform !== 'win32') {
      const existingDir = path.join(dir, 'shared-existing');
      fs.mkdirSync(existingDir, { mode: 0o755 });
      fs.chmodSync(existingDir, 0o755);
      ensureDir(existingDir, 0o700);
      expect(fs.statSync(existingDir).mode & 0o777).toBe(0o755);

      const newlyCreated = path.join(dir, 'brand-new-private');
      ensureDir(newlyCreated, 0o700);
      expect(fs.statSync(newlyCreated).mode & 0o777).toBe(0o700);
    }

    // readJsonlTail: multi-chunk long line + oversized line skipping + no trailing newline
    const longFile = path.join(dir, 'long.jsonl');
    const longPayload = 'a'.repeat(10_000);
    fs.writeFileSync(
      longFile,
      [
        JSON.stringify({ id: 'before' }),
        JSON.stringify({ id: 'oversized', pad: 'z'.repeat(25_000) }),
        JSON.stringify({ id: 'long-ok', pad: longPayload }),
        JSON.stringify({ id: 'after' }),
      ].join('\n'), // intentionally no trailing newline
      'utf8',
    );
    const rows = readJsonlTail<{ id: string; pad?: string }>(longFile, {
      limit: 10,
      chunkBytes: 4096,
      maxLineBytes: 16_000,
    });
    expect(rows.map((r) => r.id)).toEqual(['before', 'long-ok', 'after']);
    expect(rows[1]!.pad).toBe(longPayload);

    // Single-line file with no trailing newline
    const singleFile = path.join(dir, 'single.jsonl');
    fs.writeFileSync(singleFile, '{"only":true}', 'utf8');
    expect(readJsonlTail<{ only: boolean }>(singleFile, 5)).toEqual([{ only: true }]);
  });

  it('hardens vault null-prototype maps, master key errors, and EncryptedSecretMapStore.dispose', () => {
    const dir = mkTmp();
    const vault = new FileSecretVault(dir);

    // encryptFieldMap & decryptFieldMap handle '__proto__' safely via null-prototype output
    const rawMap = Object.create(null) as Record<string, string>;
    rawMap['__proto__'] = 'proto-val';
    rawMap.normal = 'ok';
    const enc = encryptFieldMap(vault, rawMap, (f) => `ctx:${f}`);
    expect(Object.getPrototypeOf(enc)).toBeNull();
    expect(Object.hasOwn(enc, '__proto__')).toBe(true);
    const dec = decryptFieldMap(vault, enc, (f) => `ctx:${f}`);
    expect(Object.getPrototypeOf(dec)).toBeNull();
    expect(Object.hasOwn(dec, '__proto__')).toBe(true);
    expect(dec['__proto__']).toBe('proto-val');
    expect(dec.normal).toBe('ok');

    // EncryptedSecretMapStore.get() returns null-prototype map preserving '__proto__' field
    const sStore = new EncryptedSecretMapStore<Record<string, string | undefined>>(path.join(dir, 'map.json'), {
      aadPrefix: 'proto-test',
      vault,
    });
    const patch = Object.create(null) as Record<string, string>;
    patch['__proto__'] = 'nested-proto-secret';
    patch.token = 'tok-1';
    sStore.set('rec1', patch);
    const loaded = sStore.get('rec1')!;
    expect(Object.getPrototypeOf(loaded)).toBeNull();
    expect(Object.hasOwn(loaded, '__proto__')).toBe(true);
    expect(loaded['__proto__']).toBe('nested-proto-secret');
    expect(loaded.token).toBe('tok-1');

    // Missing master key error is NOT masked as generic decryption failure
    const missingVault = new FileSecretVault(path.join(dir, 'no-key-dir'));
    expect(() => missingVault.decrypt(enc.normal!, 'ctx:normal')).toThrow(/Master key not found/i);

    // Corrupt master key error is NOT masked as generic decryption failure
    const badKeyDir = path.join(dir, 'bad-key-dir');
    fs.mkdirSync(badKeyDir, { recursive: true });
    fs.writeFileSync(path.join(badKeyDir, '.master.key'), 'not-32-bytes', 'utf8');
    const badVault = new FileSecretVault(badKeyDir);
    expect(() => badVault.decrypt(enc.normal!, 'ctx:normal')).toThrow(/Invalid master key/i);

    // EncryptedSecretMapStore.dispose forwards to vault.dispose
    const disposeSpy = vi.spyOn(vault, 'dispose');
    sStore.dispose();
    expect(disposeSpy).toHaveBeenCalledTimes(1);
    disposeSpy.mockRestore();
  });

  it('enforces grants validation, deepest-child precedence, timestamp merge, and stat-keyed caching', () => {
    const dir = mkTmp();
    const pStore = new PolicyGrantStore(dir);

    // Empty/whitespace target must be rejected (explicit '*' required)
    expect(() => pStore.setGrant('/work', '', 'rw')).toThrow(/must not be empty/i);
    expect(() => pStore.setGrant('/work', '   ', 'ro')).toThrow(/must not be empty/i);
    expect(() => pStore.removeGrant('/work', '')).toThrow(/must not be empty/i);
    expect(() => pStore.removeGrant('/work', '  ')).toThrow(/must not be empty/i);

    // Deeper child project wildcard ('*': 'deny' / 'ro') overrides shallower ancestor explicit target rule
    pStore.setGrant('*', 'prod-1', 'rw');
    pStore.setGrant('/work', '*', 'ro');
    pStore.setGrant('/work', 'prod-1', 'rw');
    pStore.setGrant('/work/sandbox', '*', 'deny');
    pStore.setGrant('/work/readonly-child', '*', 'ro');

    expect(pStore.effectiveGrant('/work/sandbox/deep', 'prod-1')).toBe('none');
    expect(pStore.effectiveGrant('/work/readonly-child/deep', 'prod-1')).toBe('ro');
    expect(pStore.effectiveGrant('/work/other', 'prod-1')).toBe('rw');

    // Explicit target on the same child level still beats child wildcard
    pStore.setGrant('/work/sandbox', 'prod-1', 'ro');
    expect(pStore.effectiveGrant('/work/sandbox/deep', 'prod-1')).toBe('ro');
    expect(pStore.effectiveGrant('/work/sandbox/deep', 'dev-1')).toBe('none');

    // Verify PolicyGrantStore caches parsed file keyed by (mtimeMs, size, ino) and invalidates on change
    pStore.effectiveGrant('/work/sandbox/deep', 'prod-1');
    const pCache1 = (pStore as unknown as { cache: { data: unknown } | null }).cache?.data;
    expect(pCache1).toBeDefined();
    for (let i = 0; i < 10; i += 1) {
      expect(pStore.effectiveGrant('/work/sandbox/deep', 'prod-1')).toBe('ro');
    }
    expect((pStore as unknown as { cache: { data: unknown } | null }).cache?.data).toBe(pCache1);
    // External atomic rewrite invalidates cache
    writeJsonAtomic(pStore.filePath, {
      globalDefault: 'ro',
      projects: { '/work/sandbox': { '*': 'deny', 'prod-1': 'rw' } },
    });
    expect(pStore.effectiveGrant('/work/sandbox/deep', 'prod-1')).toBe('rw');
    expect((pStore as unknown as { cache: { data: unknown } | null }).cache?.data).not.toBe(pCache1);

    // ResourceGrantStore: reject empty/whitespace resourceId
    const rStore = new ResourceGrantStore(path.join(dir, 'res.json'), { idField: 'connId' });
    expect(() => rStore.grant('/proj', '', 'ro')).toThrow(/resourceId must not be empty/i);
    expect(() => rStore.grant('/proj', '   ', 'rw')).toThrow(/resourceId must not be empty/i);

    // mergeLists prefers newer grantedAt (downgrade rw -> ro), tie-breaking rw > ro when equal/missing
    writeJsonAtomic(rStore.filePath, {
      grants: {
        '/proj/a': [
          { connId: 'c-downgrade', mode: 'rw', grantedAt: '2026-01-01T00:00:00.000Z' },
          { connId: 'c-tie', mode: 'ro', grantedAt: '2026-01-01T00:00:00.000Z' },
          { connId: 'c-missing-ts', mode: 'ro', grantedAt: '' },
        ],
        '/proj/a/': [
          { connId: 'c-downgrade', mode: 'ro', grantedAt: '2026-02-01T00:00:00.000Z' },
          { connId: 'c-tie', mode: 'rw', grantedAt: '2026-01-01T00:00:00.000Z' },
          { connId: 'c-missing-ts', mode: 'rw', grantedAt: '' },
        ],
      },
    });
    expect(rStore.check('/proj/a', 'c-downgrade')).toBe('ro');
    expect(rStore.check('/proj/a', 'c-tie')).toBe('rw');
    expect(rStore.check('/proj/a', 'c-missing-ts')).toBe('rw');

    // Verify ResourceGrantStore caches parsed file across repeated checks and invalidates on write
    const rCache1 = (rStore as unknown as { cache: { data: unknown } | null }).cache?.data;
    expect(rCache1).toBeDefined();
    for (let i = 0; i < 10; i += 1) {
      expect(rStore.check('/proj/a/sub', 'c-downgrade')).toBe('ro');
    }
    expect((rStore as unknown as { cache: { data: unknown } | null }).cache?.data).toBe(rCache1);
    rStore.grant('/proj/a', 'c-downgrade', 'rw');
    expect(rStore.check('/proj/a/sub', 'c-downgrade')).toBe('rw');
    expect((rStore as unknown as { cache: { data: unknown } | null }).cache?.data).not.toBe(rCache1);
  });

  it('guards AgyAppBridge connect/disconnect race, openAuxPane protocol, NaN maxContextItems, array sc, and noop remove', async () => {
    // 1. connect/disconnect generation guard
    let resolveConnect!: () => void;
    let capturedApp: App | undefined;
    const closeSpy = vi.spyOn(App.prototype, 'close').mockResolvedValue(undefined);
    const connectSpy = vi.spyOn(App.prototype, 'connect').mockImplementation(function (this: App) {
      capturedApp = this;
      return new Promise<void>((r) => {
        resolveConnect = r;
      });
    });
    const hostCtxSpy = vi.spyOn(App.prototype, 'getHostContext').mockReturnValue({ theme: 'dark' } as never);
    const hostCapsSpy = vi.spyOn(App.prototype, 'getHostCapabilities').mockReturnValue({
      updateModelContext: true,
    } as never);

    try {
      const toolResults: unknown[] = [];
      const hostContexts: unknown[] = [];
      const bridge = new AgyAppBridge<{ ready: boolean }>({
        name: 'RaceApp',
        version: '1.0.0',
        isInitialState: (sc): sc is { ready: boolean } => sc.ready === true,
        maxContextItems: Number.NaN,
      });
      bridge.setListeners({
        onToolResult: (s) => toolResults.push(s),
        onHostContext: (c) => hostContexts.push(c),
      });

      const connectPromise = bridge.connect();
      // Disconnect while connect() is still in-flight
      await bridge.disconnect();
      // Stale notifications arriving on old app instance must be ignored
      capturedApp?.ontoolresult?.({ structuredContent: { ready: true } } as never);
      capturedApp?.onhostcontextchanged?.({ theme: 'light' } as never);

      resolveConnect();
      await connectPromise;

      expect(closeSpy).toHaveBeenCalledTimes(1);
      expect(toolResults).toEqual([]);
      expect(hostContexts).toEqual([]);
      expect(await bridge.callTool('ping', {})).toMatchObject({ ok: false, code: 'NOT_CONNECTED' });
    } finally {
      connectSpy.mockRestore();
      closeSpy.mockRestore();
      hostCtxSpy.mockRestore();
      hostCapsSpy.mockRestore();
    }

    // 2. openAuxPane protocol check, array structuredContent check, NaN maxContextItems, and noop removeContextItem
    const isInitialSpy = vi.fn((sc: Record<string, unknown>): sc is { ready: boolean } => sc.ready === true);
    const bridge2 = new AgyAppBridge<{ ready: boolean }>({
      name: 'GuardApp',
      version: '1.0.0',
      isInitialState: isInitialSpy,
      maxContextItems: Number.POSITIVE_INFINITY,
    });
    const requestSpy = vi.fn(async () => ({ isError: false }));
    const updateCtxSpy = vi.fn(async () => {});
    const fakeApp = {
      getHostCapabilities: () => ({ updateModelContext: true, message: true, openLinks: true }),
      getHostContext: () => ({ theme: 'dark' }),
      request: requestSpy,
      updateModelContext: updateCtxSpy,
      close: async () => {},
    };
    (bridge2 as unknown as { app: unknown; connected: boolean }).app = fakeApp;
    (bridge2 as unknown as { app: unknown; connected: boolean }).connected = true;

    // browserView rejects javascript: and file: BEFORE calling host request
    expect(await bridge2.openAuxPane({ tabType: 'browserView', uri: 'javascript:alert(1)' })).toBe(false);
    expect(await bridge2.openAuxPane({ tabType: 'browserView', uri: 'file:///etc/passwd' })).toBe(false);
    expect(requestSpy).not.toHaveBeenCalled();

    expect(await bridge2.openAuxPane({ tabType: 'browserView', uri: 'https://example.com' })).toBe(true);
    expect(await bridge2.openAuxPane({ tabType: 'fileView', uri: 'file:///workspace/a.ts' })).toBe(true);
    expect(requestSpy).toHaveBeenCalledTimes(2);

    // Non-finite maxContextItems defaults to 12 (does not lose items)
    for (let i = 0; i < 14; i += 1) {
      await bridge2.attachContext(`item-${i}`, `body-${i}`);
    }
    expect(bridge2.getContextItems()).toHaveLength(12);

    // removeContextItem with missing id must NOT call updateModelContext
    updateCtxSpy.mockClear();
    await bridge2.removeContextItem('does-not-exist');
    expect(updateCtxSpy).not.toHaveBeenCalled();
    await bridge2.removeContextItem('item-13');
    expect(updateCtxSpy).toHaveBeenCalledTimes(1);

    // Array structuredContent in ontoolresult is ignored cleanly
    const connectSpy2 = vi.spyOn(App.prototype, 'connect').mockImplementation(function (this: App) {
      this.ontoolresult?.({ structuredContent: [1, 2, 3] } as never);
      return Promise.resolve();
    });
    const closeSpy2 = vi.spyOn(App.prototype, 'close').mockResolvedValue(undefined);
    const hostCtxSpy2 = vi.spyOn(App.prototype, 'getHostContext').mockReturnValue(undefined);
    const hostCapsSpy2 = vi.spyOn(App.prototype, 'getHostCapabilities').mockReturnValue(undefined);
    try {
      const b3 = new AgyAppBridge<{ ready: boolean }>({
        name: 'ArrApp',
        version: '1.0.0',
        isInitialState: isInitialSpy,
      });
      await b3.connect();
      expect(isInitialSpy).not.toHaveBeenCalled();
      await b3.disconnect();
    } finally {
      connectSpy2.mockRestore();
      closeSpy2.mockRestore();
      hostCtxSpy2.mockRestore();
      hostCapsSpy2.mockRestore();
    }
  });

  it('hardens runPluginCli symlink swap, target safety guards, tilde expansion, and corrupt status', () => {
    const dir = mkTmp();
    const pkgRoot = path.join(dir, 'pkg');
    const targetDir = path.join(dir, 'plugins', 'demo-plugin');
    fs.mkdirSync(path.join(pkgRoot, 'dist', 'mcp'), { recursive: true });
    writeJsonAtomic(path.join(pkgRoot, 'package.json'), { name: 'demo-plugin', version: '1.2.3' });
    fs.writeFileSync(path.join(pkgRoot, 'dist', 'mcp', 'server.js'), '// server', 'utf8');

    const cfg = {
      pluginName: 'demo-plugin',
      displayName: 'Demo Plugin',
      tagline: 'Test plugin',
      pkgRoot,
      bundleEntries: ['dist', 'package.json'],
      appHtmlRel: null,
    };

    // Switch from --link symlink install to copy install must succeed without deleting pkgRoot
    runPluginCli(cfg, ['install', '--link', '--target', targetDir]);
    expect(fs.lstatSync(targetDir).isSymbolicLink()).toBe(true);
    runPluginCli(cfg, ['install', '--no-deps', '--target', targetDir]);
    expect(fs.lstatSync(targetDir).isSymbolicLink()).toBe(false);
    expect(fs.lstatSync(targetDir).isDirectory()).toBe(true);
    expect(fs.existsSync(path.join(pkgRoot, 'package.json'))).toBe(true);

    // cmdStatus reports corrupt package.json instead of 'not installed'
    fs.writeFileSync(path.join(targetDir, 'package.json'), '{not valid json', 'utf8');
    const logs: string[] = [];
    const logSpy = vi.spyOn(console, 'log').mockImplementation((...a) => {
      logs.push(a.join(' '));
    });
    try {
      runPluginCli(cfg, ['status', '--target', targetDir]);
      expect(logs.join('\n')).toContain('installed (corrupt package.json)');

      // Leading '~' is expanded in resolveTargetArg
      logs.length = 0;
      runPluginCli(cfg, ['status', '--target', '~/agy-nonexistent-test-dir-xyz']);
      expect(logs.join('\n')).toContain(path.join(os.homedir(), 'agy-nonexistent-test-dir-xyz'));
    } finally {
      logSpy.mockRestore();
    }

    // Target safety guards: reject $HOME, ancestor of $HOME, shared plugins dir, and pkgRoot on uninstall
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation((() => {
      throw new Error('CLI_EXIT');
    }) as never);
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      expect(() => runPluginCli(cfg, ['uninstall', '--target', pkgRoot])).toThrow('CLI_EXIT');
      expect(fs.existsSync(pkgRoot)).toBe(true);

      expect(() => runPluginCli(cfg, ['uninstall', '--target', os.homedir()])).toThrow('CLI_EXIT');
      expect(() => runPluginCli(cfg, ['uninstall', '--target', path.dirname(os.homedir())])).toThrow('CLI_EXIT');
      expect(() => runPluginCli(cfg, ['uninstall', '--target', resolveDefaultPluginsDir()])).toThrow('CLI_EXIT');
      expect(() => runPluginCli(cfg, ['install', '--no-deps', '--target', resolveDefaultPluginsDir()])).toThrow(
        'CLI_EXIT',
      );

      // assertSafeTargetDir runs BEFORE mkdirSync(parentDir): nested path inside pkgRoot creates no dir
      const nestedInsidePkg = path.join(pkgRoot, 'never-create-me', 'child');
      expect(() => runPluginCli(cfg, ['install', '--no-deps', '--target', nestedInsidePkg])).toThrow('CLI_EXIT');
      expect(fs.existsSync(path.join(pkgRoot, 'never-create-me'))).toBe(false);
    } finally {
      exitSpy.mockRestore();
      errSpy.mockRestore();
    }
  });

  it('hardens mcp helpers: createAppErr, createModelJsonResult truncation, roots resolver, tilde/UNC normalization, HTML placeholder', async () => {
    // createAppErr protects ok, code, error from being overwritten by extra
    const errRes = createAppErr('REAL_CODE', 'real error', {
      ok: true,
      code: 'FAKE',
      error: 'fake',
      hint: 'keep-me',
    });
    expect(errRes.structuredContent).toEqual({
      ok: false,
      code: 'REAL_CODE',
      error: 'real error',
      hint: 'keep-me',
    });

    // createModelJsonResult omits structuredContent on truncation unless explicitly enabled
    const bigPayload = { msg: 'x'.repeat(200) };
    const truncDefault = createModelJsonResult(bigPayload, { maxBytes: 40 });
    expect(truncDefault.content[0]!.text).toContain('truncated');
    expect(truncDefault.structuredContent).toBeUndefined();

    const truncForced = createModelJsonResult(bigPayload, { maxBytes: 40, includeStructuredContent: true });
    expect(truncForced.structuredContent).toEqual(bigPayload);

    const smallDefault = createModelJsonResult({ ok: true }, { maxBytes: 1024 });
    expect(smallDefault.structuredContent).toEqual({ ok: true });

    // createRootsResolver skips caching pre-handshake (undefined capabilities) and backs off on failure
    let ready = false;
    let listCalls = 0;
    const sampleUri = pathToFileURL(path.resolve('/tmp/handshake-proj')).href;
    const resolver = createRootsResolver(
      {
        getClientCapabilities: () => (ready ? { roots: {} } : undefined),
        listRoots: async () => {
          listCalls += 1;
          return { roots: [{ uri: sampleUri }] };
        },
      },
      { ttlMs: 5000 },
    );
    expect(await resolver.getRoots()).toEqual([]);
    expect(listCalls).toBe(0);
    ready = true;
    const afterHandshake = await resolver.getRoots();
    expect(afterHandshake).toEqual([normalizeProjectKey('/tmp/handshake-proj')]);
    expect(listCalls).toBe(1);

    let failCalls = 0;
    const failingResolver = createRootsResolver(
      {
        getClientCapabilities: () => ({ roots: {} }),
        listRoots: async () => {
          failCalls += 1;
          throw new Error('rpc down');
        },
      },
      { ttlMs: 5000 },
    );
    expect(await failingResolver.getRoots()).toEqual([]);
    expect(await failingResolver.getRoots()).toEqual([]);
    expect(failCalls).toBe(1); // backed off instead of hammering

    // normalizeProjectKey expands leading '~' and strips Windows extended-length prefixes
    expect(normalizeProjectKey('~')).toBe(normalizeProjectKey(os.homedir()));
    expect(normalizeProjectKey('~/sub-proj')).toBe(normalizeProjectKey(path.join(os.homedir(), 'sub-proj')));
    expect(normalizeProjectKey('\\\\?\\C:\\Users\\Alice\\Proj\\', { platform: 'win32' })).toBe('c:/users/alice/proj');
    expect(normalizeProjectKey('\\\\?\\UNC\\Server\\Share\\App\\', { platform: 'win32' })).toBe('//server/share/app');
    expect(normalizeProjectKey('\\\\?\\C:\\Users\\Alice\\Proj\\')).toBe('c:/users/alice/proj');
    expect(normalizeProjectKey('\\\\?\\UNC\\Server\\Share\\App\\')).toBe('//server/share/app');

    // createAppHtmlReader ignores unexpanded ${...} env placeholder
    const dir = mkTmp();
    const htmlPath = path.join(dir, 'app.html');
    fs.writeFileSync(htmlPath, '<html>real-app</html>', 'utf8');
    const envName = 'AGY_TEST_HTML_PLACEHOLDER_XYZ';
    try {
      process.env[envName] = '${PLUGIN_APP_HTML}';
      const reader = createAppHtmlReader(htmlPath, envName, 'Placeholder App');
      expect(reader()).toBe('<html>real-app</html>');
    } finally {
      delete process.env[envName];
    }
  });

  it('hardens redactText, RotatingAuditLog surrogate boundary, and JsonStateStore/ProjectConfigStore read/default efficiency', () => {
    // redactText: curl -uuser:pass, sshpass -v -p pass, sorted extraSecrets
    const cmdLine = [
      'curl -uadmin:InlineSec1 https://example.com',
      "curl -u'bob:InlineSec2' https://example.com",
      'curl -u"carol:InlineSec3" https://example.com',
      'sshpass -v -p SshSec1 ssh -p 2222 ops@host',
      'sshpass -v -P "Password:" -p \'Ssh Sec 2\' ssh ops@host',
      'sshpass -vp SshSec3 ssh ops@host',
      'token=password123',
    ].join('\n');
    const clean = redactText(cmdLine, ['pass', 'password123']);
    for (const leaked of ['InlineSec1', 'InlineSec2', 'InlineSec3', 'SshSec1', 'Ssh Sec 2', 'SshSec3', 'word123']) {
      expect(clean).not.toContain(leaked);
    }
    expect(clean).toContain('ssh -p 2222'); // ssh port preserved!

    // ReDoS resilience on adversarial inputs (must finish in linear time)
    const adversarial = [
      '-----BEGIN RSA PRIVATE KEY-----\n'.repeat(3000),
      'curl '.repeat(4000) + '-u useronly',
      'mysql '.repeat(4000) + '-u root',
      'redis-cli '.repeat(4000) + '-h 127.0.0.1',
      'sshpass ' + '-v '.repeat(4000) + 'ssh host',
    ].join('\n');
    const start = Date.now();
    redactText(adversarial);
    expect(Date.now() - start).toBeLessThan(500);

    // RotatingAuditLog: maxFieldLength === 1 with leading emoji produces no lone high surrogate
    const dir = mkTmp();
    const audit = new RotatingAuditLog<{ command: string }>(path.join(dir, 'surrogate.jsonl'), {
      maxFieldLength: 1,
    });
    const saved = audit.append({ command: '🚀abc' });
    expect(saved.command).toBe('…');
    expect(saved.command.charCodeAt(0)).not.toBeGreaterThanOrEqual(0xd800);

    // JsonStateStore.get() calls defaults() at most once (and 0 times when sanitize reads valid file)
    let defaultCalls = 0;
    const stateStore = new JsonStateStore<{ n: number }>(path.join(dir, 'state.json'), {
      defaults: () => {
        defaultCalls += 1;
        return { n: 1 };
      },
    });
    expect(stateStore.get()).toEqual({ n: 1 });
    expect(defaultCalls).toBe(1);
    stateStore.set({ n: 2 });
    defaultCalls = 0;
    expect(stateStore.get()).toEqual({ n: 2 });
    expect(defaultCalls).toBe(1);

    let sanitizedDefaultCalls = 0;
    const sanitizedStore = new JsonStateStore<{ n: number }>(path.join(dir, 'state.json'), {
      defaults: () => {
        sanitizedDefaultCalls += 1;
        return { n: 1 };
      },
      sanitize: (raw) => ({ n: typeof raw.n === 'number' ? raw.n : 1 }),
    });
    expect(sanitizedStore.get()).toEqual({ n: 2 });
    expect(sanitizedDefaultCalls).toBe(0);

    // ProjectConfigStore.patch() loads file only once per patch
    const projStore = new ProjectConfigStore<{ a: number; b: number }>(dir, {
      fileName: 'proj-cfg.json',
      defaults: () => ({ a: 1, b: 2 }),
    });
    projStore.set('/my/proj', { a: 10, b: 20 });
    const loadSpy = vi.spyOn(projStore as unknown as { load: () => unknown }, 'load');
    try {
      const patched = projStore.patch('/my/proj', { b: 99 });
      expect(patched).toEqual({ a: 10, b: 99 });
      expect(loadSpy).toHaveBeenCalledTimes(1);
    } finally {
      loadSpy.mockRestore();
    }
  });
});
