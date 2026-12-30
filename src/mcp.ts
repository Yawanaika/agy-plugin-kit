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
export const APP_MIME_TYPE = 'text/html;profile=mcp-app';
export const APP_ONLY_META = { ui: { visibility: ['app'] as const } } as const;

const UNEXPANDED_PLACEHOLDER_RE = /\$\{[A-Za-z0-9_]+\}/;

function expandLeadingTilde(rawPath: string): string {
  if (rawPath === '~') return os.homedir();
  if (rawPath.startsWith('~/') || rawPath.startsWith('~\\')) {
    return path.join(os.homedir(), rawPath.slice(2));
  }
  return rawPath;
}

function realpathNative(p: string): string {
  const fn = typeof fs.realpathSync.native === 'function' ? fs.realpathSync.native : fs.realpathSync;
  return fn(p);
}

/**
 * Resolve symlinks and native OS casing (e.g. macOS APFS `/users` -> `/Users`) via `realpathSync.native`.
 * When `target` does not exist yet, walks up to the deepest existing ancestor, canonicalizes it,
 * and rejoins the remaining trailing segments (so `/tmp/proj/new-sub` resolves to `/private/tmp/proj/new-sub`).
 */
function resolveRealpathWithAncestor(resolved: string): string {
  if (!path.isAbsolute(resolved)) return resolved;
  try {
    return realpathNative(resolved);
  } catch {
    // Walk up until we find an existing ancestor
    const suffix: string[] = [];
    let cur = resolved;
    while (true) {
      const parent = path.dirname(cur);
      if (parent === cur || !path.isAbsolute(parent)) return resolved;
      suffix.push(path.basename(cur));
      cur = parent;
      try {
        const realAncestor = realpathNative(cur);
        return path.join(realAncestor, ...suffix.reverse());
      } catch {
        // continue walking up
      }
    }
  }
}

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
  if (explicit && !UNEXPANDED_PLACEHOLDER_RE.test(explicit)) {
    return path.resolve(expandLeadingTilde(explicit));
  }
  if (options?.envVar) {
    const fromEnv = process.env[options.envVar]?.trim();
    if (fromEnv && !UNEXPANDED_PLACEHOLDER_RE.test(fromEnv)) {
      return path.resolve(expandLeadingTilde(fromEnv));
    }
  }
  const base = options?.baseDir?.trim()
    ? path.resolve(expandLeadingTilde(options.baseDir.trim()))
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
    } else if (arg === flag && argv[i + 1] && !argv[i + 1]!.startsWith('-')) {
      raw = argv[i + 1]!;
    }
    if (raw !== undefined) {
      const val = raw.trim();
      if (val !== '' && !UNEXPANDED_PLACEHOLDER_RE.test(val)) {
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
function stripWinExtendedPrefix(rawPath: string): string {
  if (/^\\\\\?\\UNC\\/i.test(rawPath)) {
    return '\\\\' + rawPath.slice(8);
  }
  if (rawPath.startsWith('\\\\?\\')) {
    return rawPath.slice(4);
  }
  return rawPath;
}

export function normalizeProjectKey(raw: string, options?: NormalizeProjectKeyOptions): string {
  let trimmed = raw.trim();
  if (trimmed === '') return '';
  if (trimmed === GLOBAL_PROJECT_KEY) return GLOBAL_PROJECT_KEY;

  trimmed = expandLeadingTilde(stripWinExtendedPrefix(trimmed));

  const platform = options?.platform ?? process.platform;
  const isWin = platform === 'win32';
  const useRealpath = options?.realpath !== false && platform === process.platform;

  const isWinStyleOnPosix = !isWin && (/^[a-zA-Z]:[\\/]/.test(trimmed) || /^\\\\[^\\]/.test(trimmed));

  let resolved: string;
  if (isWin) {
    resolved = path.win32.resolve(trimmed);
  } else if (isWinStyleOnPosix) {
    // Handle Windows-style path even when evaluated on POSIX (e.g. historical grants or tests)
    resolved = path.win32.normalize(trimmed);
  } else {
    resolved = path.resolve(trimmed);
  }

  if (useRealpath && !isWinStyleOnPosix) {
    resolved = stripWinExtendedPrefix(resolveRealpathWithAncestor(resolved));
  }

  let normalized = resolved.replace(/\\/g, '/');
  // Strip trailing slashes except root `/` or Windows drive root `c:/`
  while (normalized.length > 1 && normalized.endsWith('/') && !/^[a-zA-Z]:\/$/.test(normalized)) {
    normalized = normalized.slice(0, -1);
  }
  if (isWin || isWinStyleOnPosix || /^[a-zA-Z]:\//.test(normalized)) {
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
    if (!/^file:\/\//i.test(uri)) return null;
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
  const failureBackoffMs = Math.min(ttlMs, 2_000);
  let cached: { roots: string[]; expiresAt: number } | null = null;
  let lastKnownRoots: string[] = [];
  let generation = 0;
  let inFlight: { gen: number; promise: Promise<string[]> } | null = null;

  const fetchOnce = async (gen: number): Promise<string[]> => {
    try {
      const caps = server.getClientCapabilities();
      if (caps === undefined) {
        // Pre-handshake: do not cache empty roots before client capabilities are negotiated
        return [];
      }
      if (!caps.roots) {
        if (gen === generation) {
          lastKnownRoots = [];
          cached = { roots: [], expiresAt: Date.now() + ttlMs };
        }
        return [];
      }

      let timer: ReturnType<typeof setTimeout> | undefined;
      let timedOut = false;
      const timeoutPromise = new Promise<null>((resolve) => {
        timer = setTimeout(() => {
          timedOut = true;
          resolve(null);
        }, timeoutMs);
        timer.unref?.();
      });

      const res = await Promise.race([server.listRoots(), timeoutPromise]);
      if (timer) clearTimeout(timer);

      if (timedOut || !res || !Array.isArray(res.roots)) {
        // Retain last known roots on transient timeout and apply short failure backoff
        if (gen === generation && failureBackoffMs > 0) {
          cached = { roots: [...lastKnownRoots], expiresAt: Date.now() + failureBackoffMs };
        }
        return [...lastKnownRoots];
      }
      const paths: string[] = [];
      for (const r of res.roots) {
        const p = typeof r?.uri === 'string' ? fileUriToPath(r.uri) : null;
        if (p) {
          const norm = normalizeProjectKey(p);
          if (norm) paths.push(norm);
        }
      }
      const unique = [...new Set(paths)];
      if (gen === generation) {
        lastKnownRoots = unique;
        cached = { roots: unique, expiresAt: Date.now() + ttlMs };
      }
      return unique;
    } catch {
      if (gen === generation && failureBackoffMs > 0) {
        cached = { roots: [...lastKnownRoots], expiresAt: Date.now() + failureBackoffMs };
      }
      return [...lastKnownRoots];
    }
  };

  return {
    async getRoots(forceRefresh = false): Promise<string[]> {
      if (!forceRefresh && cached && Date.now() < cached.expiresAt) {
        return [...cached.roots];
      }
      if (forceRefresh) {
        generation += 1;
        cached = null;
        inFlight = null;
      }
      if (!inFlight || inFlight.gen !== generation) {
        const gen = generation;
        const promise = fetchOnce(gen).finally(() => {
          if (inFlight && inFlight.gen === gen) {
            inFlight = null;
          }
        });
        inFlight = { gen, promise };
      }
      const roots = await inFlight.promise;
      return [...roots];
    },
    invalidate(): void {
      generation += 1;
      cached = null;
      inFlight = null;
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

  if (options?.trustRequestedWhenNoRoots === true && reqNorm !== '') {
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
    const filePath =
      override && override !== '' && !UNEXPANDED_PLACEHOLDER_RE.test(override) ? override : defaultPath;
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
  const limit = typeof maxBytes === 'number' && Number.isFinite(maxBytes) ? Math.floor(maxBytes) : 0;
  if (limit <= 0) {
    return { text: '', truncated: buf.length > 0, originalBytes: buf.length, keptBytes: 0 };
  }
  if (buf.length <= limit) {
    return { text: input, truncated: false, originalBytes: buf.length, keptBytes: buf.length };
  }

  // Walk back past any incomplete multi-byte UTF-8 continuation bytes (0b10xxxxxx)
  let cut = limit;
  while (cut > 0 && (buf[cut]! & 0b1100_0000) === 0b1000_0000) {
    cut -= 1;
  }
  // If we stopped at a leading byte whose sequence extends beyond limit, exclude that leading byte too
  if (cut > 0) {
    const lead = buf[cut - 1]!;
    let seqLen = 1;
    if ((lead & 0b1110_0000) === 0b1100_0000) seqLen = 2;
    else if ((lead & 0b1111_0000) === 0b1110_0000) seqLen = 3;
    else if ((lead & 0b1111_1000) === 0b1111_0000) seqLen = 4;
    if (cut - 1 + seqLen > limit) {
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
  const realArgv = resolveRealpathWithAncestor(resolvedArgv);
  const realSelf = resolveRealpathWithAncestor(selfPath);
  if (process.platform === 'win32') {
    return realArgv.toLowerCase() === realSelf.toLowerCase();
  }
  return realArgv === realSelf;
}

/**
 * Shared structured error base class for AGY plugin services (`code`, `message`, optional `details`).
 */
export class PluginError extends Error {
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'PluginError';
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

/**
 * Read `version` from a plugin's `package.json` relative to a module's `import.meta.url` or explicit path.
 */
export function readPackageVersion(metaUrlOrPkgPath: string, relativeToPkgJson = '../../package.json', fallback = '0.0.0'): string {
  try {
    const pkgPath = metaUrlOrPkgPath.startsWith('file://')
      ? path.resolve(path.dirname(fileURLToPath(metaUrlOrPkgPath)), relativeToPkgJson)
      : path.resolve(metaUrlOrPkgPath);
    const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: unknown };
    return typeof raw.version === 'string' && raw.version.trim() !== '' ? raw.version.trim() : fallback;
  } catch {
    return fallback;
  }
}

export interface McpToolJsonResponse {
  [key: string]: unknown;
  isError?: boolean;
  content: Array<{ type: 'text'; text: string }>;
  structuredContent?: Record<string, unknown>;
}

/** Standard success payload for app-only MCP tools consumed by `AgyAppBridge.callTool`. */
export function createAppOk<T>(data: T): McpToolJsonResponse {
  const payload: Record<string, unknown> = { ok: true, data };
  return {
    content: [{ type: 'text', text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

/** Standard error payload for app-only or model MCP tools. */
export function createAppErr(
  code: string,
  error: string,
  extra?: Record<string, unknown>,
  options?: { isError?: boolean },
): McpToolJsonResponse {
  const payload: Record<string, unknown> = { ...(extra ?? {}), ok: false, code, error };
  return {
    isError: options?.isError !== false,
    content: [{ type: 'text', text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

/** Standard model-facing JSON tool result with UTF-8 safe byte truncation (default 64 KiB). */
export function createModelJsonResult(
  payload: Record<string, unknown>,
  options?: { maxBytes?: number; includeStructuredContent?: boolean },
): McpToolJsonResponse {
  const maxBytes = options?.maxBytes ?? 64 * 1024;
  const serialized = JSON.stringify(payload, null, 2);
  const trunc = truncateUtf8(serialized, maxBytes);
  const text = trunc.truncated
    ? `${trunc.text}\n\n... [truncated ${trunc.originalBytes - trunc.keptBytes} bytes]`
    : trunc.text;
  const includeStructured =
    options?.includeStructuredContent === false
      ? false
      : options?.includeStructuredContent === true || !trunc.truncated;
  return {
    content: [{ type: 'text', text }],
    ...(includeStructured ? { structuredContent: payload } : {}),
  };
}
