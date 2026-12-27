/**
 * MCP server helpers for AGY plugins:
 * - CLI flag parsing (ignoring unexpanded `${PLUGIN_*}` placeholders)
 * - Project path normalization (`realpathSync` + Windows drive casing) & deepest-ancestor matching
 * - TTL-cached MCP `roots/list` resolver with proper timeout cleanup
 * - mtime-cached MCP App HTML reader with safe HTML fallback escaping
 * - UTF-8 safe byte truncation for LLM context protection
 * - Graceful shutdown on SIGINT, SIGTERM, and stdio close/end
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

export const GLOBAL_PROJECT_KEY = '*';

export interface ResolvePluginDataDirOptions {
  /** Explicit data directory (e.g. from CLI `--data-dir` or test fixture). Takes highest priority. */
  dataDir?: string;
  /** Optional environment variable name overriding the default path (e.g. `AGY_DBTOOL_DATA_DIR`). */
  envVar?: string;
  /** Override base `plugin_data` directory (defaults to `~/.gemini/antigravity/plugin_data`). */
  baseDir?: string;
}

/**
 * Resolve a plugin's persistent data directory using the standard AGY 3-tier precedence:
 * 1. Explicit `options.dataDir`
 * 2. Environment variable `process.env[options.envVar]`
 * 3. `~/.gemini/antigravity/plugin_data/<pluginName>`
 */
export function resolvePluginDataDir(pluginName: string, options?: ResolvePluginDataDirOptions): string {
  const explicit = options?.dataDir?.trim();
  if (explicit) return path.resolve(explicit);
  if (options?.envVar) {
    const fromEnv = process.env[options.envVar]?.trim();
    if (fromEnv) return path.resolve(fromEnv);
  }
  const base = options?.baseDir?.trim()
    ? path.resolve(options.baseDir.trim())
    : path.join(os.homedir(), '.gemini', 'antigravity', 'plugin_data');
  return path.join(base, pluginName);
}

/**
 * Resolve the default Antigravity plugins installation root (`~/.gemini/config/plugins`).
 */
export function resolveDefaultPluginsDir(homeDir?: string): string {
  return path.join(homeDir ?? os.homedir(), '.gemini', 'config', 'plugins');
}

export function parseCliFlag(argv: readonly string[], flag: string): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    let raw: string | undefined;
    if (arg.startsWith(`${flag}=`)) {
      raw = arg.slice(flag.length + 1);
    } else if (arg === flag && argv[i + 1]) {
      raw = argv[i + 1]!;
    }
    if (raw !== undefined) {
      const val = raw.trim();
      if (val !== '' && !/^\$\{[A-Z0-9_]+\}$/.test(val)) {
        return val;
      }
    }
  }
  return undefined;
}

export interface NormalizeProjectKeyOptions {
  /** Resolve symlinks via `fs.realpathSync` when path exists (default true). */
  realpath?: boolean;
  /** Override platform for deterministic testing. */
  platform?: NodeJS.Platform;
}

/**
 * Normalize a workspace/project path into a canonical forward-slash key.
 * - Preserves `'*'` (`GLOBAL_PROJECT_KEY`).
 * - Returns `''` for empty/whitespace inputs (never silently resolves to `process.cwd()`).
 * - Resolves symlinks (e.g. macOS `/var` -> `/private/var`) when target exists.
 * - Normalizes Windows backslashes and lowercases drive letters/paths on Windows.
 */
export function normalizeProjectKey(raw: string, options?: NormalizeProjectKeyOptions): string {
  const trimmed = raw.trim();
  if (trimmed === '') return '';
  if (trimmed === GLOBAL_PROJECT_KEY) return GLOBAL_PROJECT_KEY;

  const platform = options?.platform ?? process.platform;
  const isWin = platform === 'win32';
  const useRealpath = options?.realpath !== false && platform === process.platform;

  let resolved: string;
  if (isWin) {
    resolved = path.win32.resolve(trimmed);
  } else if (/^[a-zA-Z]:[\\/]/.test(trimmed)) {
    // Handle Windows-style path even when evaluated on POSIX (e.g. historical grants or tests)
    resolved = path.win32.normalize(trimmed);
  } else {
    resolved = path.resolve(trimmed);
  }

  if (useRealpath) {
    try {
      resolved = fs.realpathSync(resolved);
    } catch {
      // Path may not exist yet — keep lexical resolution
    }
  }

  let normalized = resolved.replace(/\\/g, '/');
  // Strip trailing slashes except root `/` or Windows drive root `c:/`
  while (normalized.length > 1 && normalized.endsWith('/') && !/^[a-zA-Z]:\/$/.test(normalized)) {
    normalized = normalized.slice(0, -1);
  }
  if (isWin || /^[a-zA-Z]:\//.test(normalized)) {
    normalized = normalized.toLowerCase();
  }
  return normalized;
}

export function isSameOrSubpath(candidatePath: string, rootPath: string): boolean {
  if (!candidatePath || !rootPath) return false;
  if (candidatePath === rootPath) return true;
  const prefix = rootPath.endsWith('/') ? rootPath : `${rootPath}/`;
  return candidatePath.startsWith(prefix);
}

/**
 * Find the deepest matching project key (exact match or closest ancestor directory)
 * among `projectKeys` for a normalized `targetPath`.
 */
export function matchDeepestAncestorKey(
  projectKeys: Iterable<string>,
  targetPath: string,
  options?: NormalizeProjectKeyOptions,
): string | undefined {
  const normTarget = normalizeProjectKey(targetPath, options);
  if (!normTarget || normTarget === GLOBAL_PROJECT_KEY) return undefined;

  let bestKey: string | undefined;
  let bestLen = -1;

  for (const rawKey of projectKeys) {
    if (rawKey === GLOBAL_PROJECT_KEY) continue;
    const normKey = normalizeProjectKey(rawKey, options);
    if (!normKey) continue;
    if (isSameOrSubpath(normTarget, normKey) && normKey.length > bestLen) {
      bestKey = rawKey;
      bestLen = normKey.length;
    }
  }
  return bestKey;
}

export interface McpRootsClientLike {
  getClientCapabilities(): { roots?: unknown } | undefined;
  listRoots(): Promise<{ roots?: Array<{ uri?: unknown }> }>;
}

export interface RootsResolver {
  getRoots(forceRefresh?: boolean): Promise<string[]>;
  invalidate(): void;
}

function fileUriToPath(uri: string): string | null {
  try {
    if (!uri.startsWith('file://')) return null;
    return fileURLToPath(uri);
  } catch {
    return null;
  }
}

/**
 * Create a TTL-cached MCP `roots/list` resolver that avoids firing an RPC on every keystroke/poll
 * and properly cleans up race timers to prevent open handle leaks.
 */
export function createRootsResolver(
  server: McpRootsClientLike,
  options?: { ttlMs?: number; timeoutMs?: number },
): RootsResolver {
  const ttlMs = options?.ttlMs ?? 10_000;
  const timeoutMs = options?.timeoutMs ?? 1_500;
  let cached: { roots: string[]; expiresAt: number } | null = null;
  let inFlight: Promise<string[]> | null = null;

  const fetchOnce = async (): Promise<string[]> => {
    try {
      const caps = server.getClientCapabilities();
      if (!caps?.roots) return [];

      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeoutPromise = new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), timeoutMs);
        timer.unref?.();
      });

      const res = await Promise.race([server.listRoots(), timeoutPromise]);
      if (timer) clearTimeout(timer);

      if (!res || !Array.isArray(res.roots)) return [];
      const paths: string[] = [];
      for (const r of res.roots) {
        const p = typeof r?.uri === 'string' ? fileUriToPath(r.uri) : null;
        if (p) {
          const norm = normalizeProjectKey(p);
          if (norm) paths.push(norm);
        }
      }
      const unique = [...new Set(paths)];
      cached = { roots: unique, expiresAt: Date.now() + ttlMs };
      return unique;
    } catch {
      return [];
    }
  };

  return {
    async getRoots(forceRefresh = false): Promise<string[]> {
      if (!forceRefresh && cached && Date.now() < cached.expiresAt) {
        return [...cached.roots];
      }
      if (!inFlight) {
        inFlight = fetchOnce().finally(() => {
          inFlight = null;
        });
      }
      const roots = await inFlight;
      return [...roots];
    },
    invalidate(): void {
      cached = null;
    },
  };
}

export interface ResolveProjectPathOptions {
  /** Fallback active project path selected in UI state. */
  fallbackActive?: string;
  /** Optional environment variable value (already read or passed in). */
  envProject?: string;
  /**
   * When MCP client reports NO roots (e.g. Desktop Hub), whether to trust model-supplied `requested` path.
   * Defaults to `false` when `envProject` or `fallbackActive` is present, preventing cross-project grant spoofing.
   */
  trustRequestedWhenNoRoots?: boolean;
}

/**
 * Resolve effective project path for model tool calls:
 * - When MCP roots are present, any `requested` path under a root is converged to that **root**
 *   (so subdirectory paths cannot bypass root-level `ro`/`deny` rules or miss root-level grants).
 *   Requests outside active roots are rejected by falling back to `roots[0]`.
 * - When no roots are available, prefers trusted server sources (`envProject`, `fallbackActive`)
 *   before falling back to `requested` (if allowed) or `GLOBAL_PROJECT_KEY`.
 */
export function resolveModelProjectPath(
  requested: string | undefined,
  roots: readonly string[],
  options?: ResolveProjectPathOptions,
): string {
  const normRoots = roots.map((r) => normalizeProjectKey(r)).filter((r) => r !== '' && r !== GLOBAL_PROJECT_KEY);
  const reqNorm = typeof requested === 'string' ? normalizeProjectKey(requested) : '';

  if (normRoots.length > 0) {
    if (reqNorm !== '' && reqNorm !== GLOBAL_PROJECT_KEY) {
      // Pick the deepest root containing reqNorm, and return the root itself
      const matchedRoot = matchDeepestAncestorKey(normRoots, reqNorm);
      if (matchedRoot) return matchedRoot;
    }
    return normRoots[0]!;
  }

  const envProj = options?.envProject ? normalizeProjectKey(options.envProject) : '';
  if (envProj && envProj !== GLOBAL_PROJECT_KEY) return envProj;

  const fallback = options?.fallbackActive ? normalizeProjectKey(options.fallbackActive) : '';
  if (fallback && fallback !== GLOBAL_PROJECT_KEY) return fallback;

  if (options?.trustRequestedWhenNoRoots !== false && reqNorm !== '') {
    return reqNorm;
  }

  return GLOBAL_PROJECT_KEY;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Create an mtime+size cached MCP App HTML reader that avoids synchronous 1MB+ disk reads on every view open
 * while still hot-reloading automatically when the bundle is rebuilt or overridden via env var.
 */
export function createAppHtmlReader(defaultPath: string, envVarName: string, appTitle: string): () => string {
  let cachedPath = '';
  let cachedMtimeMs = -1;
  let cachedSize = -1;
  let cachedHtml = '';

  return () => {
    const override = process.env[envVarName]?.trim();
    const filePath = override && override !== '' ? override : defaultPath;
    try {
      const stat = fs.statSync(filePath);
      if (
        cachedHtml !== '' &&
        cachedPath === filePath &&
        cachedMtimeMs === stat.mtimeMs &&
        cachedSize === stat.size
      ) {
        return cachedHtml;
      }
      const html = fs.readFileSync(filePath, 'utf8');
      cachedPath = filePath;
      cachedMtimeMs = stat.mtimeMs;
      cachedSize = stat.size;
      cachedHtml = html;
      return html;
    } catch {
      const safeTitle = escapeHtml(appTitle);
      const safePath = escapeHtml(filePath);
      return `<!doctype html><html><body style="font-family:system-ui;padding:24px;">
        <h2>${safeTitle} UI not built</h2>
        <p>Expected bundle at <code>${safePath}</code>. Run <code>npm run build</code> inside the plugin directory.</p>
      </body></html>`;
    }
  };
}

export interface TruncateUtf8Result {
  text: string;
  truncated: boolean;
  originalBytes: number;
  keptBytes: number;
}

/**
 * UTF-8 boundary-safe byte truncation so multi-byte CJK/emoji characters are never split into replacement chars.
 */
export function truncateUtf8(input: string, maxBytes: number): TruncateUtf8Result {
  const buf = Buffer.from(input, 'utf8');
  if (maxBytes <= 0) {
    return { text: '', truncated: buf.length > 0, originalBytes: buf.length, keptBytes: 0 };
  }
  if (buf.length <= maxBytes) {
    return { text: input, truncated: false, originalBytes: buf.length, keptBytes: buf.length };
  }

  // Walk back past any incomplete multi-byte UTF-8 continuation bytes (0b10xxxxxx)
  let cut = maxBytes;
  while (cut > 0 && (buf[cut]! & 0b1100_0000) === 0b1000_0000) {
    cut -= 1;
  }
  // If we stopped at a leading byte whose sequence extends beyond maxBytes, exclude that leading byte too
  if (cut > 0) {
    const lead = buf[cut - 1]!;
    let seqLen = 1;
    if ((lead & 0b1110_0000) === 0b1100_0000) seqLen = 2;
    else if ((lead & 0b1111_0000) === 0b1110_0000) seqLen = 3;
    else if ((lead & 0b1111_1000) === 0b1111_0000) seqLen = 4;
    if (cut - 1 + seqLen > maxBytes) {
      cut -= 1;
    }
  }

  return {
    text: buf.subarray(0, cut).toString('utf8'),
    truncated: true,
    originalBytes: buf.length,
    keptBytes: cut,
  };
}

/**
 * Register idempotent shutdown handlers for SIGINT, SIGTERM, and stdio pipe closure (`stdin` end/close),
 * ensuring background pools, tunnels, timers, and child processes are disposed and the process exits cleanly.
 */
export function setupGracefulShutdown(
  dispose: () => void | Promise<void>,
  options?: { exitProcess?: boolean; timeoutMs?: number },
): () => void {
  const exitProcess = options?.exitProcess !== false;
  const timeoutMs = options?.timeoutMs ?? 5_000;
  let shuttingDown = false;

  const trigger = () => {
    if (shuttingDown) return;
    shuttingDown = true;

    const forceTimer = setTimeout(() => {
      if (exitProcess) process.exit(0);
    }, timeoutMs);
    forceTimer.unref?.();

    Promise.resolve()
      .then(() => dispose())
      .catch(() => {
        // best-effort shutdown
      })
      .finally(() => {
        clearTimeout(forceTimer);
        if (exitProcess) process.exit(0);
      });
  };

  process.once('SIGINT', trigger);
  process.once('SIGTERM', trigger);
  process.stdin.once('end', trigger);
  process.stdin.once('close', trigger);

  return () => {
    process.off('SIGINT', trigger);
    process.off('SIGTERM', trigger);
    process.stdin.off('end', trigger);
    process.stdin.off('close', trigger);
  };
}

export function isDirectEntrypoint(argv1: string | undefined, metaUrl: string): boolean {
  if (!argv1) return false;
  const selfPath = fileURLToPath(metaUrl);
  const resolvedArgv = path.resolve(argv1);
  if (resolvedArgv === selfPath) return true;
  try {
    return fs.realpathSync(resolvedArgv) === fs.realpathSync(selfPath);
  } catch {
    return false;
  }
}
