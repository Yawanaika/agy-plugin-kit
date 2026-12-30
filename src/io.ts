/**
 * Atomic JSON / rotating JSONL file I/O and cross-process file locks with strict 0700/0600 permissions.
 */
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

export const DIR_MODE = 0o700;
export const FILE_MODE = 0o600;
export const DEFAULT_AUDIT_MAX_BYTES = 10 * 1024 * 1024; // 10 MiB

const sleepBuf = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms: number): void {
  if (ms <= 0) return;
  Atomics.wait(sleepBuf, 0, 0, ms);
}

export function chmodBestEffort(target: string, mode: number): void {
  try {
    fs.chmodSync(target, mode);
  } catch {
    // Ignore on platforms/filesystems (e.g. Windows) where POSIX chmod is unsupported
  }
}

export function ensureDir(dir: string, mode = DIR_MODE): void {
  const resolved = path.resolve(dir);
  if (fs.existsSync(resolved)) {
    return;
  }
  const created = fs.mkdirSync(resolved, { recursive: true, mode });
  if (created !== undefined) {
    chmodBestEffort(resolved, mode);
  }
}

export interface ReadJsonOptions {
  /** Move corrupt JSON files aside to `<file>.corrupt.<ts>.bak` before returning fallback (default true). */
  backupCorrupt?: boolean;
}

function readFileWithWindowsRetry(filePath: string): string {
  const maxAttempts = process.platform === 'win32' ? 5 : 1;
  let lastErr: unknown;
  for (let i = 0; i < maxAttempts; i += 1) {
    try {
      return fs.readFileSync(filePath, 'utf8');
    } catch (err) {
      lastErr = err;
      const code = (err as NodeJS.ErrnoException)?.code;
      if (process.platform === 'win32' && (code === 'EPERM' || code === 'EBUSY' || code === 'EACCES')) {
        sleepSync(25 * (i + 1));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

export function readJson<T>(filePath: string, fallback: T, options?: ReadJsonOptions): T {
  let raw: string;
  try {
    raw = readFileWithWindowsRetry(filePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT') return fallback;
    throw err;
  }
  if (raw.trim() === '') return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch (err) {
    if (err instanceof SyntaxError && options?.backupCorrupt !== false) {
      try {
        const bak = `${filePath}.corrupt.${Date.now()}.bak`;
        renameWithWindowsRetry(filePath, bak);
        chmodBestEffort(bak, FILE_MODE);
      } catch {
        // Ignore backup error
      }
    }
    return fallback;
  }
}

export function renameWithWindowsRetry(src: string, dest: string): void {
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
        // Brief sleep retry for transient antivirus/indexer locks on Windows
        sleepSync(25 * (i + 1));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

export function writeJsonAtomic(filePath: string, data: unknown, mode = FILE_MODE): void {
  if (data === undefined) {
    throw new Error('writeJsonAtomic: data must not be undefined');
  }
  const dir = path.dirname(filePath);
  ensureDir(dir);
  const tmp = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`,
  );
  const serialized = JSON.stringify(data, null, 2);
  if (serialized === undefined) {
    throw new Error('writeJsonAtomic: data is not JSON-serializable');
  }
  const payload = serialized + '\n';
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

function tryAcquireSyncLock(lockPath: string, token: string, timeoutMs: number, staleMs: number): boolean {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    // Pre-check lstatSync before openSync('wx'): on Windows, CreateFileW(CREATE_NEW) follows
    // dangling file symlinks instead of returning EEXIST.
    try {
      if (fs.lstatSync(lockPath).isSymbolicLink()) return false;
    } catch (preErr) {
      if ((preErr as NodeJS.ErrnoException)?.code !== 'ENOENT') return false;
    }
    try {
      const fd = fs.openSync(lockPath, 'wx', FILE_MODE);
      try {
        fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, token, ts: Date.now() }) + '\n', 'utf8');
      } catch (writeErr) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
        try {
          fs.rmSync(lockPath, { force: true });
        } catch {
          // ignore
        }
        throw writeErr;
      }
      fs.closeSync(fd);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EEXIST') return false;
      try {
        const lstat = fs.lstatSync(lockPath);
        if (lstat.isSymbolicLink()) return false;
        const ageMs = Date.now() - lstat.mtimeMs;
        const meta = readLockMetadata(lockPath);
        const deadHolder = typeof meta?.pid === 'number' && isPidDead(meta.pid);
        if ((staleMs > 0 && ageMs > staleMs) || deadHolder) {
          const staleTmp = `${lockPath}.stale.${process.pid}.${randomBytes(4).toString('hex')}`;
          try {
            renameWithWindowsRetry(lockPath, staleTmp);
            try {
              fs.rmSync(staleTmp, { force: true });
            } catch {
              // ignore cleanup error
            }
          } catch {
            // another contender already reaped it
          }
        }
      } catch {
        // lock disappeared
      }
      if (Date.now() >= deadline) return false;
      sleepSync(15);
    }
  }
}

function releaseSyncLock(lockPath: string, token: string): void {
  try {
    const lstat = fs.lstatSync(lockPath);
    if (lstat.isSymbolicLink()) return;
    const meta = readLockMetadata(lockPath);
    if (meta?.token === token) {
      fs.rmSync(lockPath, { force: true });
    }
  } catch {
    // ignore
  }
}

export function appendJsonl(filePath: string, record: unknown, options?: AppendJsonlOptions | number): void {
  if (record === undefined) {
    throw new Error('appendJsonl: record must not be undefined');
  }
  const serialized = JSON.stringify(record);
  if (serialized === undefined) {
    throw new Error('appendJsonl: record is not JSON-serializable');
  }

  const opts: AppendJsonlOptions =
    typeof options === 'number' ? { mode: options } : (options ?? {});
  const mode = opts.mode ?? FILE_MODE;
  const maxBytes = opts.maxBytes ?? DEFAULT_AUDIT_MAX_BYTES;

  const dir = path.dirname(filePath);
  ensureDir(dir);

  const line = serialized + '\n';
  const lineBytes = Buffer.byteLength(line, 'utf8');

  if (maxBytes > 0) {
    let needsRotation = false;
    try {
      const stat = fs.statSync(filePath);
      needsRotation = stat.size > 0 && stat.size + lineBytes > maxBytes;
    } catch {
      // file does not exist yet
    }
    if (needsRotation) {
      const rotLockPath = `${filePath}.rot.lock`;
      const rotToken = randomBytes(8).toString('hex');
      if (tryAcquireSyncLock(rotLockPath, rotToken, 500, 5_000)) {
        try {
          const curStat = fs.statSync(filePath);
          if (curStat.size > 0 && curStat.size + lineBytes > maxBytes) {
            const rotated = `${filePath}.1`;
            try {
              // On POSIX rename atomically replaces rotated without pre-deleting it; on Windows use retry helper
              renameWithWindowsRetry(filePath, rotated);
              chmodBestEffort(rotated, mode);
            } catch {
              // Fallback on Windows if target couldn't be overwritten directly
              if (process.platform === 'win32') {
                try {
                  fs.rmSync(rotated, { force: true });
                  renameWithWindowsRetry(filePath, rotated);
                  chmodBestEffort(rotated, mode);
                } catch {
                  // ignore race during rotation
                }
              }
            }
          }
        } catch {
          // file already rotated or removed by another writer
        } finally {
          releaseSyncLock(rotLockPath, rotToken);
        }
      }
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
  /** Safety cap on single-line byte length to avoid unbounded memory growth on newline-free files (default 4 MiB). */
  maxLineBytes?: number;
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
  const maxLineBytes = opts.maxLineBytes ?? 4 * 1024 * 1024;

  let fd: number;
  try {
    fd = fs.openSync(filePath, 'r');
  } catch {
    return [];
  }

  const collectedNewestFirst: T[] = [];
  let scannedLines = 0;

  const processLine = (rawLine: string): boolean => {
    const line = rawLine.trim();
    if (!line) return false;
    if (scannedLines >= maxScanLines) return true;
    scannedLines += 1;
    if (maxLineBytes > 0 && Buffer.byteLength(line, 'utf8') > maxLineBytes) {
      return scannedLines >= maxScanLines;
    }
    try {
      const parsed = JSON.parse(line) as T;
      if (!opts.filter || opts.filter(parsed)) {
        collectedNewestFirst.push(parsed);
        if (collectedNewestFirst.length >= limit) return true;
      }
    } catch {
      // skip malformed JSONL lines
    }
    return scannedLines >= maxScanLines;
  };

  try {
    const stat = fs.fstatSync(fd);
    let pos = stat.size;
    // Accumulate newline-free tail chunks in reverse order to avoid O(N^2) Buffer.concat
    let carryChunks: Buffer[] = [];
    let carryBytes = 0;
    let carryOverflow = false;

    while (pos > 0 && collectedNewestFirst.length < limit && scannedLines < maxScanLines) {
      const readSize = Math.min(chunkBytes, pos);
      pos -= readSize;
      const chunk = Buffer.allocUnsafe(readSize);
      const bytesRead = fs.readSync(fd, chunk, 0, readSize, pos);
      const slice = chunk.subarray(0, bytesRead);

      // Split on raw 0x0A ('\n') byte BEFORE UTF-8 decoding so multi-byte characters spanning
      // chunk boundaries are never corrupted into U+FFFD replacement characters.
      const firstNl = slice.indexOf(0x0a);
      if (pos > 0 && firstNl === -1) {
        if (!carryOverflow) {
          carryBytes += slice.length;
          if (maxLineBytes > 0 && carryBytes > maxLineBytes) {
            carryOverflow = true;
            carryChunks = [];
          } else {
            carryChunks.push(slice);
          }
        }
        continue;
      }

      const lastNl = firstNl === -1 ? -1 : slice.lastIndexOf(0x0a);
      const tailPart = lastNl === -1 ? slice : slice.subarray(lastNl + 1);

      if (carryOverflow || (maxLineBytes > 0 && tailPart.length + carryBytes > maxLineBytes)) {
        scannedLines += 1;
      } else if (tailPart.length > 0 || carryChunks.length > 0) {
        const lineBuf =
          carryChunks.length === 0 ? tailPart : Buffer.concat([tailPart, ...carryChunks.reverse()]);
        processLine(lineBuf.toString('utf8'));
      }
      carryChunks = [];
      carryBytes = 0;
      carryOverflow = false;

      if (collectedNewestFirst.length >= limit || scannedLines >= maxScanLines) break;

      if (lastNl !== -1) {
        if (pos > 0) {
          if (firstNl < lastNl) {
            const middle = slice.subarray(firstNl + 1, lastNl);
            const parts = middle.toString('utf8').split(/\r?\n/);
            for (let i = parts.length - 1; i >= 0; i -= 1) {
              if (processLine(parts[i]!)) break;
            }
          }
          if (collectedNewestFirst.length >= limit || scannedLines >= maxScanLines) break;
          if (firstNl > 0) {
            const headPart = slice.subarray(0, firstNl);
            if (maxLineBytes > 0 && headPart.length > maxLineBytes) {
              carryOverflow = true;
            } else {
              carryChunks = [headPart];
              carryBytes = headPart.length;
            }
          }
        } else if (lastNl > 0) {
          const remaining = slice.subarray(0, lastNl);
          const parts = remaining.toString('utf8').split(/\r?\n/);
          for (let i = parts.length - 1; i >= 0; i -= 1) {
            if (processLine(parts[i]!)) break;
          }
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

function isPidDead(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'ESRCH';
  }
}

function readLockMetadata(lockPath: string): { pid?: number; token?: string; ts?: number } | null {
  try {
    const raw = fs.readFileSync(lockPath, 'utf8').trim();
    if (!raw) return null;
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as { pid?: number; token?: string; ts?: number };
    }
    return null;
  } catch {
    return null;
  }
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
  const ownToken = randomBytes(12).toString('hex');

  ensureDir(path.dirname(lockPath));

  let acquired = false;
  while (!acquired) {
    // Pre-check lstatSync before openSync('wx'): on Windows, CreateFileW(CREATE_NEW) follows
    // dangling file symlinks instead of failing with EEXIST.
    try {
      const pre = fs.lstatSync(lockPath);
      if (pre.isSymbolicLink()) {
        throw new Error(`Refusing to use symbolic link as lock file: ${lockPath}`);
      }
    } catch (preErr) {
      if ((preErr as NodeJS.ErrnoException)?.code !== 'ENOENT') throw preErr;
    }
    try {
      const fd = fs.openSync(lockPath, 'wx', FILE_MODE);
      try {
        fs.writeFileSync(
          fd,
          JSON.stringify({ pid: process.pid, token: ownToken, ts: Date.now() }) + '\n',
          'utf8',
        );
      } catch (writeErr) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
        try {
          fs.rmSync(lockPath, { force: true });
        } catch {
          // ignore
        }
        throw writeErr;
      }
      fs.closeSync(fd);
      acquired = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'EEXIST') throw err;

      // Check for symlink, stale lock, or crashed PID
      let fastRetry = false;
      let lstat: fs.Stats | null = null;
      try {
        lstat = fs.lstatSync(lockPath);
      } catch {
        // lock already disappeared
        fastRetry = true;
      }

      if (lstat !== null) {
        if (lstat.isSymbolicLink()) {
          throw new Error(`Refusing to use symbolic link as lock file: ${lockPath}`);
        }
        const ageMs = Date.now() - lstat.mtimeMs;
        const meta = readLockMetadata(lockPath);
        const deadHolder = typeof meta?.pid === 'number' && isPidDead(meta.pid);
        if ((staleMs > 0 && ageMs > staleMs) || deadHolder) {
          const observedIno = lstat.ino;
          const observedMtimeMs = lstat.mtimeMs;
          const observedToken = meta?.token;
          const reapLockPath = `${lockPath}.reap`;
          const reapToken = randomBytes(8).toString('hex');
          const REAP_STALE_MS = 5_000;

          let reapAcquired = false;
          try {
            if (fs.lstatSync(reapLockPath).isSymbolicLink()) {
              throw new Error(`Refusing to use symbolic link as lock file: ${reapLockPath}`);
            }
          } catch (reapPreErr) {
            if ((reapPreErr as NodeJS.ErrnoException)?.code !== 'ENOENT') throw reapPreErr;
          }
          try {
            const rfd = fs.openSync(reapLockPath, 'wx', FILE_MODE);
            try {
              fs.writeFileSync(
                rfd,
                JSON.stringify({ pid: process.pid, token: reapToken, ts: Date.now() }) + '\n',
                'utf8',
              );
            } catch (writeErr) {
              try {
                fs.closeSync(rfd);
              } catch {
                // ignore
              }
              try {
                fs.rmSync(reapLockPath, { force: true });
              } catch {
                // ignore
              }
              throw writeErr;
            }
            fs.closeSync(rfd);
            reapAcquired = true;
          } catch (reapOpenErr) {
            if ((reapOpenErr as NodeJS.ErrnoException)?.code === 'EEXIST') {
              try {
                const rlstat = fs.lstatSync(reapLockPath);
                if (!rlstat.isSymbolicLink()) {
                  const rmeta = readLockMetadata(reapLockPath);
                  const rdead = typeof rmeta?.pid === 'number' && isPidDead(rmeta.pid);
                  if (Date.now() - rlstat.mtimeMs > REAP_STALE_MS || rdead) {
                    const rtmp = `${reapLockPath}.stale.${process.pid}.${randomBytes(4).toString('hex')}`;
                    renameWithWindowsRetry(reapLockPath, rtmp);
                    try {
                      fs.rmSync(rtmp, { force: true });
                    } catch {
                      // ignore
                    }
                  }
                }
              } catch {
                // ignore
              }
            }
          }

          if (reapAcquired) {
            try {
              const reStat = fs.lstatSync(lockPath);
              if (reStat.isSymbolicLink()) {
                throw new Error(`Refusing to use symbolic link as lock file: ${lockPath}`);
              }
              const reMeta = readLockMetadata(lockPath);
              const sameToken =
                observedToken !== undefined ? reMeta?.token === observedToken : reMeta?.token === undefined;
              const sameInode =
                observedIno !== 0 && reStat.ino !== 0
                  ? reStat.ino === observedIno
                  : reStat.mtimeMs === observedMtimeMs;
              const reAgeMs = Date.now() - reStat.mtimeMs;
              const reDeadHolder = typeof reMeta?.pid === 'number' && isPidDead(reMeta.pid);
              const stillStale = (staleMs > 0 && reAgeMs > staleMs) || reDeadHolder;
              if (stillStale && sameToken && sameInode) {
                const staleTmp = `${lockPath}.stale.${process.pid}.${randomBytes(4).toString('hex')}`;
                renameWithWindowsRetry(lockPath, staleTmp);
                try {
                  fs.rmSync(staleTmp, { force: true });
                } catch {
                  // ignore cleanup error
                }
                fastRetry = true;
              }
            } catch (reapErr) {
              if (reapErr instanceof Error && reapErr.message.includes('symbolic link')) {
                throw reapErr;
              }
              // lock disappeared or another contender already replaced it
              fastRetry = true;
            } finally {
              releaseSyncLock(reapLockPath, reapToken);
            }
          }
        }
      }

      if (Date.now() >= deadline) {
        throw new Error(`Timed out acquiring lock: ${lockPath}`);
      }
      await new Promise((resolve) => setTimeout(resolve, fastRetry ? Math.min(5, pollMs) : pollMs));
    }
  }

  let heartbeat: ReturnType<typeof setInterval> | undefined;
  if (staleMs > 0) {
    const intervalMs = Math.max(500, Math.floor(staleMs / 3));
    heartbeat = setInterval(() => {
      try {
        const lstat = fs.lstatSync(lockPath);
        if (lstat.isSymbolicLink()) return;
        const meta = readLockMetadata(lockPath);
        if (meta?.token === ownToken) {
          const now = new Date();
          fs.utimesSync(lockPath, now, now);
        }
      } catch {
        // ignore if lock already released
      }
    }, intervalMs);
    heartbeat.unref?.();
  }

  try {
    return await fn();
  } finally {
    if (heartbeat) clearInterval(heartbeat);
    releaseSyncLock(lockPath, ownToken);
  }
}
