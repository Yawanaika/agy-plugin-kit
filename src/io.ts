/**
 * Atomic JSON / rotating JSONL file I/O and cross-process file locks with strict 0700/0600 permissions.
 */
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

export const DIR_MODE = 0o700;
export const FILE_MODE = 0o600;
export const DEFAULT_AUDIT_MAX_BYTES = 10 * 1024 * 1024; // 10 MiB

const ensuredDirs = new Set<string>();

export function chmodBestEffort(target: string, mode: number): void {
  try {
    fs.chmodSync(target, mode);
  } catch {
    // Ignore on platforms/filesystems (e.g. Windows) where POSIX chmod is unsupported
  }
}

export function ensureDir(dir: string, mode = DIR_MODE): void {
  const resolved = path.resolve(dir);
  if (!fs.existsSync(resolved)) {
    fs.mkdirSync(resolved, { recursive: true, mode });
    chmodBestEffort(resolved, mode);
    ensuredDirs.add(resolved);
    return;
  }
  if (!ensuredDirs.has(resolved)) {
    chmodBestEffort(resolved, mode);
    ensuredDirs.add(resolved);
  }
}

export interface ReadJsonOptions {
  /** Move corrupt JSON files aside to `<file>.corrupt.<ts>.bak` before returning fallback (default true). */
  backupCorrupt?: boolean;
}

export function readJson<T>(filePath: string, fallback: T, options?: ReadJsonOptions): T {
  if (!fs.existsSync(filePath)) return fallback;
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    if (raw.trim() === '') return fallback;
    return JSON.parse(raw) as T;
  } catch {
    if (options?.backupCorrupt !== false) {
      try {
        const bak = `${filePath}.corrupt.${Date.now()}.bak`;
        fs.renameSync(filePath, bak);
        chmodBestEffort(bak, FILE_MODE);
      } catch {
        // Ignore backup error
      }
    }
    return fallback;
  }
}

function renameWithWindowsRetry(src: string, dest: string): void {
  const maxAttempts = process.platform === 'win32' ? 5 : 1;
  let lastErr: unknown;
  for (let i = 0; i < maxAttempts; i += 1) {
    try {
      fs.renameSync(src, dest);
      return;
    } catch (err) {
      lastErr = err;
      const code = (err as NodeJS.ErrnoException)?.code;
      if (process.platform === 'win32' && (code === 'EPERM' || code === 'EBUSY' || code === 'EACCES')) {
        // Brief busy-wait retry for transient antivirus/indexer locks on Windows
        const end = Date.now() + 25 * (i + 1);
        while (Date.now() < end) {
          // spin briefly
        }
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

export function writeJsonAtomic(filePath: string, data: unknown, mode = FILE_MODE): void {
  const dir = path.dirname(filePath);
  ensureDir(dir);
  const tmp = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`,
  );
  const payload = JSON.stringify(data, null, 2) + '\n';
  fs.writeFileSync(tmp, payload, { encoding: 'utf8', mode });
  chmodBestEffort(tmp, mode);
  try {
    renameWithWindowsRetry(tmp, filePath);
  } catch (err) {
    try {
      fs.rmSync(tmp, { force: true });
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
  chmodBestEffort(filePath, mode);
}

export interface AppendJsonlOptions {
  mode?: number;
  /** Rotate `<file>` to `<file>.1` when size reaches or exceeds maxBytes (default 10 MiB; 0 disables rotation). */
  maxBytes?: number;
}

export function appendJsonl(filePath: string, record: unknown, options?: AppendJsonlOptions | number): void {
  const opts: AppendJsonlOptions =
    typeof options === 'number' ? { mode: options } : (options ?? {});
  const mode = opts.mode ?? FILE_MODE;
  const maxBytes = opts.maxBytes ?? DEFAULT_AUDIT_MAX_BYTES;

  const dir = path.dirname(filePath);
  ensureDir(dir);

  const line = JSON.stringify(record) + '\n';
  const lineBytes = Buffer.byteLength(line, 'utf8');

  if (maxBytes > 0) {
    try {
      const stat = fs.statSync(filePath);
      if (stat.size > 0 && stat.size + lineBytes > maxBytes) {
        const rotated = `${filePath}.1`;
        try {
          fs.rmSync(rotated, { force: true });
        } catch {
          // ignore
        }
        try {
          fs.renameSync(filePath, rotated);
          chmodBestEffort(rotated, mode);
        } catch {
          // ignore race during rotation
        }
      }
    } catch {
      // file does not exist yet
    }
  }

  const existed = fs.existsSync(filePath);
  fs.appendFileSync(filePath, line, { encoding: 'utf8', mode });
  if (!existed) {
    chmodBestEffort(filePath, mode);
  }
}

export interface ReadJsonlTailOptions<T> {
  limit?: number;
  /** Filter entries while scanning backwards from EOF; scanning stops once `limit` matches are collected. */
  filter?: (entry: T) => boolean;
  /** Safety cap on total lines inspected when filtering sparse matches (default 10000). */
  maxScanLines?: number;
  /** Chunk size in bytes for reverse reads (default 64 KiB). */
  chunkBytes?: number;
  /** Return newest-first when true, oldest-first (chronological) when false (default false). */
  newestFirst?: boolean;
}

/**
 * Memory-bounded reverse chunked reader for JSONL files.
 * Reads from EOF backwards in 64 KiB blocks instead of loading the entire file into memory.
 */
export function readJsonlTail<T>(filePath: string, limitOrOpts: number | ReadJsonlTailOptions<T> = 200): T[] {
  const opts: ReadJsonlTailOptions<T> =
    typeof limitOrOpts === 'number' ? { limit: limitOrOpts } : limitOrOpts;
  const limit = opts.limit ?? 200;
  if (limit <= 0) return [];
  const maxScanLines = opts.maxScanLines ?? Math.max(limit * 20, 10_000);
  const chunkBytes = Math.max(4096, opts.chunkBytes ?? 64 * 1024);

  let fd: number;
  try {
    fd = fs.openSync(filePath, 'r');
  } catch {
    return [];
  }

  const collectedNewestFirst: T[] = [];
  let scannedLines = 0;

  try {
    const stat = fs.fstatSync(fd);
    let pos = stat.size;
    let carry = Buffer.alloc(0);

    while (pos > 0 && collectedNewestFirst.length < limit && scannedLines < maxScanLines) {
      const readSize = Math.min(chunkBytes, pos);
      pos -= readSize;
      const chunk = Buffer.allocUnsafe(readSize);
      const bytesRead = fs.readSync(fd, chunk, 0, readSize, pos);
      const combined = carry.length > 0 ? Buffer.concat([chunk.subarray(0, bytesRead), carry]) : chunk.subarray(0, bytesRead);

      const text = combined.toString('utf8');
      const parts = text.split(/\r?\n/);

      // If we haven't reached BOF, the first segment may be an incomplete line — carry it into next chunk.
      if (pos > 0) {
        carry = Buffer.from(parts.shift() ?? '', 'utf8');
      } else {
        carry = Buffer.alloc(0);
      }

      for (let i = parts.length - 1; i >= 0; i -= 1) {
        const line = parts[i]?.trim();
        if (!line) continue;
        scannedLines += 1;
        if (scannedLines > maxScanLines) break;
        try {
          const parsed = JSON.parse(line) as T;
          if (!opts.filter || opts.filter(parsed)) {
            collectedNewestFirst.push(parsed);
            if (collectedNewestFirst.length >= limit) break;
          }
        } catch {
          // skip malformed JSONL lines
        }
      }
    }

    if (pos === 0 && carry.length > 0 && collectedNewestFirst.length < limit && scannedLines < maxScanLines) {
      const line = carry.toString('utf8').trim();
      if (line) {
        try {
          const parsed = JSON.parse(line) as T;
          if (!opts.filter || opts.filter(parsed)) {
            collectedNewestFirst.push(parsed);
          }
        } catch {
          // skip malformed
        }
      }
    }
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
  }

  return opts.newestFirst ? collectedNewestFirst : collectedNewestFirst.reverse();
}

export interface FileLockOptions {
  /** Max wait time in ms to acquire the lock (default 10000). */
  timeoutMs?: number;
  /** Poll interval in ms when lock is held by another process (default 50). */
  pollMs?: number;
  /** Consider an existing lock stale if older than staleMs (default 120000). */
  staleMs?: number;
}

/**
 * Acquire an exclusive lock file (`O_EXCL`) across processes/async tasks, execute `fn`, and release.
 */
export async function withFileLock<T>(
  lockPath: string,
  fn: () => Promise<T> | T,
  options?: FileLockOptions,
): Promise<T> {
  const timeoutMs = options?.timeoutMs ?? 10_000;
  const pollMs = Math.max(10, options?.pollMs ?? 50);
  const staleMs = options?.staleMs ?? 120_000;
  const deadline = Date.now() + timeoutMs;

  ensureDir(path.dirname(lockPath));

  let acquired = false;
  while (!acquired) {
    try {
      const fd = fs.openSync(lockPath, 'wx', FILE_MODE);
      try {
        fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, ts: Date.now() }) + '\n', 'utf8');
      } finally {
        fs.closeSync(fd);
      }
      acquired = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'EEXIST') throw err;

      // Check for stale lock
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > staleMs) {
          try {
            fs.rmSync(lockPath, { force: true });
            continue;
          } catch {
            // another contender removed it
          }
        }
      } catch {
        // lock already disappeared
        continue;
      }

      if (Date.now() >= deadline) {
        throw new Error(`Timed out acquiring lock: ${lockPath}`);
      }
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
  }

  try {
    return await fn();
  } finally {
    try {
      fs.rmSync(lockPath, { force: true });
    } catch {
      // ignore
    }
  }
}
