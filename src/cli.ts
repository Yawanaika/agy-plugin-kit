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
  /** Relative path to built MCP App HTML (default `dist/app/index.html`). */
  appHtmlRel?: string;
  /** Optional extra subcommands (e.g. `web`, `sync` for agy-market). */
  extraCommands?: Record<string, PluginCliExtraCommand>;
}

function parseOption(args: readonly string[], flag: string): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === flag && args[i + 1]) return args[i + 1];
    if (args[i]!.startsWith(`${flag}=`)) return args[i]!.slice(flag.length + 1);
  }
  return undefined;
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
  for (const sig of ['SIGINT', 'SIGTERM'] as const) {
    process.on(sig, () => {
      if (!child.killed) child.kill(sig);
    });
  }
  child.on('exit', (code, signal) => {
    if (signal) process.kill(process.pid, signal);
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
  const appHtmlRel = config.appHtmlRel ?? path.join('dist', 'app', 'index.html');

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
    const target = path.resolve(parseOption(args, '--target') ?? defaultPluginDir);
    const useLink = args.includes('--link');
    const skipDeps = args.includes('--no-deps');

    const serverEntry = path.join(pkgRoot, serverEntryRel);
    const appHtml = path.join(pkgRoot, appHtmlRel);
    if (!fs.existsSync(serverEntry) || !fs.existsSync(appHtml)) {
      console.error(`[${config.pluginName}] Built artifacts not found in dist/. Run \`npm run build\` first.`);
      process.exit(1);
    }

    const parentDir = path.dirname(target);
    fs.mkdirSync(parentDir, { recursive: true });

    if (useLink) {
      if (target === pkgRoot) {
        console.log(`[${config.pluginName}] Target is already the package directory: ${target}`);
        return;
      }
      removeExisting(target);
      fs.symlinkSync(pkgRoot, target, process.platform === 'win32' ? 'junction' : 'dir');
      console.log(`[${config.pluginName}] Linked plugin: ${target} -> ${pkgRoot}`);
    } else {
      if (target === pkgRoot) {
        console.error(`[${config.pluginName}] Refusing to overwrite the source package directory itself.`);
        process.exit(1);
      }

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
          fs.renameSync(target, backupDir);
        }
        try {
          fs.renameSync(stagingDir, target);
        } catch (swapErr) {
          if (hadExisting && pathExistsOrSymlink(backupDir)) {
            try {
              fs.renameSync(backupDir, target);
            } catch {
              // best effort rollback
            }
          }
          throw swapErr;
        }
        if (hadExisting && pathExistsOrSymlink(backupDir)) {
          removeExisting(backupDir);
        }
        console.log(`[${config.pluginName}] Installed plugin bundle v${version} to ${target}`);
      } catch (err) {
        removeExisting(stagingDir);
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
    const target = path.resolve(parseOption(args, '--target') ?? defaultPluginDir);
    if (!pathExistsOrSymlink(target)) {
      console.log(`[${config.pluginName}] Not installed at ${target}`);
      return;
    }
    removeExisting(target);
    console.log(`[${config.pluginName}] Removed plugin at ${target}`);
    console.log(`[${config.pluginName}] User data preserved at ${defaultDataDir}`);
  };

  const cmdStatus = (args: string[]) => {
    const target = path.resolve(parseOption(args, '--target') ?? defaultPluginDir);
    let state = 'not installed';
    try {
      const stat = fs.lstatSync(target);
      if (stat.isSymbolicLink()) {
        state = `symlink -> ${fs.readlinkSync(target)}`;
      } else if (stat.isDirectory()) {
        const installedPkg = path.join(target, 'package.json');
        if (fs.existsSync(installedPkg)) {
          const meta = JSON.parse(fs.readFileSync(installedPkg, 'utf8')) as { version?: string };
          state = `installed (v${meta.version ?? 'unknown'})`;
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
  } else if (config.extraCommands && cmd in config.extraCommands) {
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
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: unknown };
    if (typeof pkg.version !== 'string' || pkg.version.trim() === '') {
      errors.push('package.json is missing a valid string "version" field');
    } else {
      files.packageJson = pkg.version.trim();
    }
  }

  const pluginPath = path.join(rootDir, 'plugin.json');
  const pluginExists = fs.existsSync(pluginPath);
  const requirePlugin = options?.requirePluginJson ?? pluginExists;
  if (requirePlugin) {
    if (!pluginExists) {
      errors.push(`Missing plugin.json at ${pluginPath}`);
    } else {
      const plugin = JSON.parse(fs.readFileSync(pluginPath, 'utf8')) as { version?: unknown };
      if (typeof plugin.version !== 'string' || plugin.version.trim() === '') {
        errors.push('plugin.json is missing a valid string "version" field');
      } else {
        files.pluginJson = plugin.version.trim();
      }
    }
  }

  if (options?.checkLockfile !== false) {
    const lockPath = path.join(rootDir, 'package-lock.json');
    if (fs.existsSync(lockPath)) {
      const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as {
        version?: unknown;
        packages?: Record<string, { version?: unknown }>;
      };
      if (typeof lock.version === 'string') files.lockfileRoot = lock.version.trim();
      const selfVer = lock.packages?.['']?.version;
      if (typeof selfVer === 'string') files.lockfileSelf = selfVer.trim();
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
