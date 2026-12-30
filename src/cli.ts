/**
 * Cross-platform, atomic AGY plugin CLI runner (`install`, `uninstall`, `status`, `serve`, + custom commands).
 *
 * Fixes three critical pitfalls shared by hand-rolled plugin CLIs:
 * 1. Windows Node >= 22 (CVE-2024-27980): invokes `npm.cmd` with `shell: true` to prevent EINVAL.
 * 2. Atomic staging install: copies and installs dependencies in a sibling staging directory first,
 *    then swaps into target with rollback if anything fails (never destroys a working install on network error).
 * 3. Deterministic installs: includes `package-lock.json` when present and prefers `npm ci --omit=dev`.
 */
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { renameWithWindowsRetry } from './io.js';
import { isSameOrSubpath, normalizeProjectKey, resolveDefaultPluginsDir } from './mcp.js';

export interface PluginCliExtraCommand {
  usage: string;
  description: string;
  run: (args: string[], pkgRoot: string) => void;
}

export interface PluginCliConfig {
  /** Package / plugin slug (e.g. `agy-dbtool`). */
  pluginName: string;
  /** Human-readable display title (e.g. `AGY DB Tool`). */
  displayName: string;
  /** One-line CLI tagline. */
  tagline: string;
  /** Package root directory (typically `path.resolve(__dirname, '..')`). */
  pkgRoot: string;
  /** Entries copied into `~/.gemini/config/plugins/<pluginName>` on install. */
  bundleEntries: readonly string[];
  /** Relative path to built server entry (default `dist/mcp/server.js`). */
  serverEntryRel?: string;
  /** Relative path to built MCP App HTML (default `dist/app/index.html`; pass `null` for headless plugins). */
  appHtmlRel?: string | null;
  /** Optional extra subcommands (e.g. `web`, `sync` for agy-market). */
  extraCommands?: Record<string, PluginCliExtraCommand>;
}

function parseOptionStrict(args: readonly string[], flag: string): { present: boolean; value?: string; error?: string } {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === flag) {
      const next = args[i + 1];
      if (!next || next.trim() === '' || next.startsWith('-')) {
        return { present: true, error: `Option ${flag} requires a non-empty path value` };
      }
      return { present: true, value: next.trim() };
    }
    if (arg.startsWith(`${flag}=`)) {
      const val = arg.slice(flag.length + 1).trim();
      if (val === '' || val.startsWith('-')) {
        return { present: true, error: `Option ${flag} requires a non-empty path value` };
      }
      return { present: true, value: val };
    }
  }
  return { present: false };
}

function expandLeadingTilde(rawPath: string): string {
  if (rawPath === '~') return os.homedir();
  if (rawPath.startsWith('~/') || rawPath.startsWith('~\\')) {
    return path.join(os.homedir(), rawPath.slice(2));
  }
  return rawPath;
}

function assertSafeTargetDir(target: string, pluginName: string, pkgRoot?: string): void {
  const resolved = path.resolve(target);
  if (path.dirname(resolved) === resolved) {
    throw new Error(`[${pluginName}] Refusing to use filesystem root as target directory: ${resolved}`);
  }
  let isSymlink = false;
  try {
    isSymlink = fs.lstatSync(resolved).isSymbolicLink();
  } catch {
    // target does not exist yet
  }
  let normTarget: string;
  if (isSymlink) {
    // Canonicalize parent + basename instead of dereferencing the symlink target itself,
    // allowing copy installs or uninstalls over an existing `--link` symlink pointing to pkgRoot.
    const normParent = normalizeProjectKey(path.dirname(resolved));
    const base = path.basename(resolved);
    const joined = normParent.endsWith('/') ? `${normParent}${base}` : `${normParent}/${base}`;
    normTarget = process.platform === 'win32' ? joined.toLowerCase() : joined;
  } else {
    normTarget = normalizeProjectKey(resolved);
  }
  const normHome = normalizeProjectKey(os.homedir());
  if (normHome && isSameOrSubpath(normHome, normTarget)) {
    throw new Error(`[${pluginName}] Refusing to use home directory or its ancestor as target directory: ${resolved}`);
  }
  const normPluginsDir = normalizeProjectKey(resolveDefaultPluginsDir());
  if (normPluginsDir && isSameOrSubpath(normPluginsDir, normTarget)) {
    throw new Error(
      `[${pluginName}] Refusing to use shared Antigravity plugins directory as target directory: ${resolved}`,
    );
  }
  if (pkgRoot) {
    const normPkg = normalizeProjectKey(pkgRoot);
    if (normPkg && (isSameOrSubpath(normTarget, normPkg) || isSameOrSubpath(normPkg, normTarget))) {
      throw new Error(
        `[${pluginName}] Refusing to use a target that overlaps the source package directory: ${resolved}`,
      );
    }
  }
}

function pathExistsOrSymlink(target: string): boolean {
  try {
    fs.lstatSync(target);
    return true;
  } catch {
    return false;
  }
}

function removeExisting(target: string): void {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(target);
  } catch {
    return;
  }
  if (stat.isSymbolicLink() || stat.isFile()) {
    fs.unlinkSync(target);
  } else {
    fs.rmSync(target, { recursive: true, force: true });
  }
}

function runNpmInstall(cwd: string, hasLockfile: boolean): number {
  const isWin = process.platform === 'win32';
  const npmCmd = isWin ? 'npm.cmd' : 'npm';
  const args = hasLockfile
    ? ['ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund']
    : ['install', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'];

  const res = spawnSync(npmCmd, args, {
    cwd,
    stdio: 'inherit',
    // Required on Windows with Node >= 22 (CVE-2024-27980) when spawning .cmd batch wrappers
    shell: isWin,
  });

  if (res.error) {
    console.error(`[npm] failed to spawn ${npmCmd}: ${res.error.message}`);
    return 1;
  }

  // If `npm ci` fails due to minor lockfile mismatch (e.g. npm version difference), fall back cleanly to `npm install`
  if (res.status !== 0 && hasLockfile) {
    const fallback = spawnSync(
      npmCmd,
      ['install', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'],
      { cwd, stdio: 'inherit', shell: isWin },
    );
    if (fallback.error) {
      console.error(`[npm] fallback install failed: ${fallback.error.message}`);
      return 1;
    }
    return fallback.status ?? 1;
  }

  return res.status ?? 0;
}

export function spawnNodeScript(scriptPath: string, args: readonly string[]): void {
  const child = spawn(process.execPath, [scriptPath, ...args], {
    stdio: 'inherit',
  });
  const forwardSigint = () => {
    if (!child.killed) child.kill('SIGINT');
  };
  const forwardSigterm = () => {
    if (!child.killed) child.kill('SIGTERM');
  };
  process.on('SIGINT', forwardSigint);
  process.on('SIGTERM', forwardSigterm);
  const detach = () => {
    process.off('SIGINT', forwardSigint);
    process.off('SIGTERM', forwardSigterm);
  };
  child.on('error', (err) => {
    detach();
    console.error(`[spawn] failed to launch ${scriptPath}: ${err.message}`);
    process.exit(1);
  });
  child.on('exit', (code, signal) => {
    detach();
    if (signal) {
      process.kill(process.pid, signal);
      return;
    }
    process.exit(code ?? 0);
  });
}

export function runPluginCli(config: PluginCliConfig, argv: readonly string[] = process.argv.slice(2)): void {
  const pkgRoot = path.resolve(config.pkgRoot);
  const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8')) as {
    version?: string;
    dependencies?: Record<string, string>;
  };
  const version = pkgJson.version ?? '0.0.0';
  const defaultPluginDir = path.join(os.homedir(), '.gemini', 'config', 'plugins', config.pluginName);
  const defaultDataDir = path.join(os.homedir(), '.gemini', 'antigravity', 'plugin_data', config.pluginName);
  const serverEntryRel = config.serverEntryRel ?? path.join('dist', 'mcp', 'server.js');
  const appHtmlRel = config.appHtmlRel === undefined ? path.join('dist', 'app', 'index.html') : config.appHtmlRel;

  const resolveTargetArg = (args: string[]): string => {
    const parsed = parseOptionStrict(args, '--target');
    if (parsed.error) {
      console.error(`[${config.pluginName}] ${parsed.error}`);
      process.exit(1);
    }
    return path.resolve(parsed.value ? expandLeadingTilde(parsed.value) : defaultPluginDir);
  };

  const printHelp = () => {
    const extraLines = config.extraCommands
      ? Object.values(config.extraCommands)
          .map((c) => `  ${config.pluginName} ${c.usage.padEnd(24)} ${c.description}`)
          .join('\n')
      : '';
    console.log(`${config.pluginName} v${version} — ${config.tagline}

Usage:
  ${config.pluginName} install [options]     Install AGY plugin bundle to ~/.gemini/config/plugins/${config.pluginName}
  ${config.pluginName} uninstall [options]   Remove installed AGY plugin bundle (preserves user data)
  ${config.pluginName} status [options]      Show installation status and data directory
  ${config.pluginName} serve [args...]       Start the MCP stdio server directly (e.g. --data-dir=...)${extraLines ? '\n' + extraLines : ''}

Options:
  --target <dir>                   Override plugin install directory
  --link                           Symlink current package directory instead of copying (for local dev)
  --no-deps                        Skip installing runtime dependencies when copying
  -v, --version                    Print version
  -h, --help                       Show this help
`);
  };

  const cmdInstall = (args: string[]) => {
    const target = resolveTargetArg(args);
    const useLink = args.includes('--link');
    const skipDeps = args.includes('--no-deps');

    const serverEntry = path.join(pkgRoot, serverEntryRel);
    const appHtml = appHtmlRel !== null ? path.join(pkgRoot, appHtmlRel) : null;
    if (!fs.existsSync(serverEntry) || (appHtml !== null && !fs.existsSync(appHtml))) {
      console.error(`[${config.pluginName}] Built artifacts not found in dist/. Run \`npm run build\` first.`);
      process.exit(1);
    }

    if (useLink && normalizeProjectKey(target) === normalizeProjectKey(pkgRoot)) {
      console.log(`[${config.pluginName}] Target is already the package directory: ${target}`);
      return;
    }

    try {
      assertSafeTargetDir(target, config.pluginName, pkgRoot);
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    }

    const parentDir = path.dirname(target);
    fs.mkdirSync(parentDir, { recursive: true });

    if (useLink) {
      removeExisting(target);
      fs.symlinkSync(pkgRoot, target, process.platform === 'win32' ? 'junction' : 'dir');
      console.log(`[${config.pluginName}] Linked plugin: ${target} -> ${pkgRoot}`);
    } else {
      const nonce = `${process.pid}-${randomBytes(4).toString('hex')}`;
      const stagingDir = path.join(parentDir, `.${config.pluginName}-staging-${nonce}`);
      const backupDir = path.join(parentDir, `.${config.pluginName}-bak-${nonce}`);

      try {
        fs.mkdirSync(stagingDir, { recursive: true });
        const entriesToCopy = new Set([...config.bundleEntries, 'package-lock.json']);
        for (const entry of entriesToCopy) {
          const src = path.join(pkgRoot, entry);
          if (!fs.existsSync(src)) continue;
          fs.cpSync(src, path.join(stagingDir, entry), { recursive: true });
        }

        const hasRuntimeDeps = pkgJson.dependencies && Object.keys(pkgJson.dependencies).length > 0;
        if (!skipDeps && hasRuntimeDeps) {
          console.log(`[${config.pluginName}] Installing runtime dependencies in staging directory...`);
          const hasLockfile = fs.existsSync(path.join(stagingDir, 'package-lock.json'));
          const status = runNpmInstall(stagingDir, hasLockfile);
          if (status !== 0) {
            throw new Error(`npm dependency install failed (exit ${status})`);
          }
        }

        // Atomic swap with rollback protection so an existing install is never left broken
        const hadExisting = pathExistsOrSymlink(target);
        if (hadExisting) {
          renameWithWindowsRetry(target, backupDir);
        }
        try {
          renameWithWindowsRetry(stagingDir, target);
        } catch (swapErr) {
          if (hadExisting && pathExistsOrSymlink(backupDir)) {
            try {
              renameWithWindowsRetry(backupDir, target);
            } catch {
              // best effort rollback
            }
          }
          throw swapErr;
        }
        if (hadExisting && pathExistsOrSymlink(backupDir)) {
          try {
            removeExisting(backupDir);
          } catch (cleanupErr) {
            console.warn(
              `[${config.pluginName}] Warning: installed new version, but failed to clean up backup ${backupDir}: ${
                cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr)
              }`,
            );
          }
        }
        console.log(`[${config.pluginName}] Installed plugin bundle v${version} to ${target}`);
      } catch (err) {
        try {
          removeExisting(stagingDir);
        } catch {
          // ignore cleanup error so root error is never masked
        }
        console.error(`[${config.pluginName}] Installation failed: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    }

    console.log(`
[${config.pluginName}] Installation complete!
  Plugin directory : ${target}
  Plugin data dir  : ${defaultDataDir}

Next step:
  Open Antigravity Customizations (or refresh MCP servers) to enable "${config.displayName}".
`);
  };

  const cmdUninstall = (args: string[]) => {
    const target = resolveTargetArg(args);
    try {
      assertSafeTargetDir(target, config.pluginName, pkgRoot);
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    }
    if (!pathExistsOrSymlink(target)) {
      console.log(`[${config.pluginName}] Not installed at ${target}`);
      return;
    }
    removeExisting(target);
    console.log(`[${config.pluginName}] Removed plugin at ${target}`);
    console.log(`[${config.pluginName}] User data preserved at ${defaultDataDir}`);
  };

  const cmdStatus = (args: string[]) => {
    const target = resolveTargetArg(args);
    let state = 'not installed';
    try {
      const stat = fs.lstatSync(target);
      if (stat.isSymbolicLink()) {
        state = `symlink -> ${fs.readlinkSync(target)}`;
      } else if (stat.isDirectory()) {
        const installedPkg = path.join(target, 'package.json');
        if (fs.existsSync(installedPkg)) {
          try {
            const meta = JSON.parse(fs.readFileSync(installedPkg, 'utf8')) as { version?: string };
            state = `installed (v${meta.version ?? 'unknown'})`;
          } catch {
            state = 'installed (corrupt package.json)';
          }
        } else {
          state = 'installed (directory)';
        }
      }
    } catch {
      state = 'not installed';
    }
    console.log(`${config.pluginName} v${version}`);
    console.log(`  Plugin path : ${target}`);
    console.log(`  Status      : ${state}`);
    console.log(`  Data dir    : ${defaultDataDir}`);
  };

  const cmdServe = (args: string[]) => {
    const serverEntry = path.join(pkgRoot, serverEntryRel);
    if (!fs.existsSync(serverEntry)) {
      console.error(`[${config.pluginName}] Server bundle not found. Run \`npm run build\` first.`);
      process.exit(1);
    }
    spawnNodeScript(serverEntry, args);
  };

  const cmd = argv[0];
  const rest = argv.slice(1);

  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    printHelp();
  } else if (cmd === '-v' || cmd === '--version' || cmd === 'version') {
    console.log(version);
  } else if (cmd === 'install') {
    cmdInstall(rest);
  } else if (cmd === 'uninstall') {
    cmdUninstall(rest);
  } else if (cmd === 'status') {
    cmdStatus(rest);
  } else if (cmd === 'serve') {
    cmdServe(rest);
  } else if (config.extraCommands && Object.hasOwn(config.extraCommands, cmd)) {
    config.extraCommands[cmd]!.run(rest, pkgRoot);
  } else {
    console.error(`[${config.pluginName}] Unknown command: ${cmd}`);
    printHelp();
    process.exit(1);
  }
}

export interface VersionAlignmentOptions {
  /** Package root directory (defaults to `process.cwd()`). */
  rootDir?: string;
  /** Optional git tag (e.g. `v1.2.0` or `1.2.0`) that must match `package.json`. */
  expectedTag?: string;
  /**
   * Whether `plugin.json` is required and must match `package.json`.
   * Defaults to `true` when `plugin.json` exists in `rootDir`, or `false` if omitted and absent.
   */
  requirePluginJson?: boolean;
  /** Whether to check `package-lock.json` when present (default `true`). */
  checkLockfile?: boolean;
}

export interface VersionAlignmentResult {
  ok: boolean;
  version: string | null;
  files: {
    packageJson: string | null;
    pluginJson: string | null;
    lockfileRoot: string | null;
    lockfileSelf: string | null;
  };
  errors: string[];
}

/**
 * Validate that `package.json`, `plugin.json` (when present/required), `package-lock.json`,
 * and an optional release tag all declare the exact same SemVer version string.
 */
export function checkVersionAlignment(options?: VersionAlignmentOptions): VersionAlignmentResult {
  const rootDir = path.resolve(options?.rootDir ?? process.cwd());
  const errors: string[] = [];
  const files: VersionAlignmentResult['files'] = {
    packageJson: null,
    pluginJson: null,
    lockfileRoot: null,
    lockfileSelf: null,
  };

  const pkgPath = path.join(rootDir, 'package.json');
  if (!fs.existsSync(pkgPath)) {
    errors.push(`Missing package.json at ${pkgPath}`);
  } else {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: unknown };
      if (typeof pkg.version !== 'string' || pkg.version.trim() === '') {
        errors.push('package.json is missing a valid string "version" field');
      } else {
        files.packageJson = pkg.version.trim();
      }
    } catch (err) {
      errors.push(`Failed to parse package.json: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const pluginPath = path.join(rootDir, 'plugin.json');
  const pluginExists = fs.existsSync(pluginPath);
  const requirePlugin = options?.requirePluginJson ?? pluginExists;
  if (requirePlugin) {
    if (!pluginExists) {
      errors.push(`Missing plugin.json at ${pluginPath}`);
    } else {
      try {
        const plugin = JSON.parse(fs.readFileSync(pluginPath, 'utf8')) as { version?: unknown };
        if (typeof plugin.version !== 'string' || plugin.version.trim() === '') {
          errors.push('plugin.json is missing a valid string "version" field');
        } else {
          files.pluginJson = plugin.version.trim();
        }
      } catch (err) {
        errors.push(`Failed to parse plugin.json: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }

  if (options?.checkLockfile !== false) {
    const lockPath = path.join(rootDir, 'package-lock.json');
    if (fs.existsSync(lockPath)) {
      try {
        const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as {
          version?: unknown;
          packages?: Record<string, { version?: unknown }>;
        };
        if (typeof lock.version === 'string' && lock.version.trim() !== '') {
          files.lockfileRoot = lock.version.trim();
        } else {
          errors.push('package-lock.json is missing a valid string "version" field');
        }
        const selfVer = lock.packages?.['']?.version;
        if (typeof selfVer === 'string' && selfVer.trim() !== '') {
          files.lockfileSelf = selfVer.trim();
        } else if (lock.packages && typeof lock.packages === 'object') {
          errors.push('package-lock.json packages[""] is missing a valid string "version" field');
        }
      } catch (err) {
        errors.push(`Failed to parse package-lock.json: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }

  const target = files.packageJson;
  if (target) {
    if (files.pluginJson !== null && files.pluginJson !== target) {
      errors.push(`plugin.json version (${files.pluginJson}) does not match package.json (${target})`);
    }
    if (files.lockfileRoot !== null && files.lockfileRoot !== target) {
      errors.push(`package-lock.json version (${files.lockfileRoot}) does not match package.json (${target})`);
    }
    if (files.lockfileSelf !== null && files.lockfileSelf !== target) {
      errors.push(`package-lock.json packages[""].version (${files.lockfileSelf}) does not match package.json (${target})`);
    }
    if (options?.expectedTag && options.expectedTag.trim() !== '') {
      const normalizedTag = options.expectedTag.trim().replace(/^v/i, '');
      if (normalizedTag !== target) {
        errors.push(`Release tag (${options.expectedTag}) does not match package.json (${target})`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    version: target,
    files,
    errors,
  };
}

/**
 * CLI-friendly wrapper around `checkVersionAlignment` that prints mismatches and throws on failure.
 */
export function assertVersionAlignment(options?: VersionAlignmentOptions): VersionAlignmentResult {
  const res = checkVersionAlignment(options);
  if (!res.ok) {
    throw new Error(`Version alignment failed:\n- ${res.errors.join('\n- ')}`);
  }
  return res;
}
