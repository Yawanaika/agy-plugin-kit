/**
 * One-time SHA-256 scope-bound confirmation challenge store with constant-time comparison and bounded capacity.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export interface StoredChallenge<TMeta = unknown> {
  id: string;
  hash: string;
  scopeKey: string;
  createdAt: number;
  expiresAt: number;
  meta?: TMeta;
}

export interface ChallengeStoreOptions {
  /** Challenge lifetime in ms (default 5 minutes). */
  ttlMs?: number;
  /** Maximum active pending challenges before evicting oldest (default 1024). */
  maxEntries?: number;
  /** ID prefix (default 'ch_'). */
  prefix?: string;
  /** Random bytes length for challenge ID (default 12 => 24 hex chars). */
  idBytes?: number;
  /** Sweep timer interval in ms (default 60s; 0 disables background sweep). */
  sweepIntervalMs?: number;
  /** Clock provider for deterministic testing. */
  now?: () => number;
  /**
   * When true, a challenge issued with an empty `scopeKey` (`''`) matches any `scopeKey` on consume.
   * Defaults to `false` (strict exact scope equality).
   */
  matchEmptyScope?: boolean;
}

export type ChallengeConsumeResult<TMeta = unknown> =
  | { ok: true; meta?: TMeta }
  | { ok: false };

export class ChallengeStore<TMeta = unknown> {
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly prefix: string;
  private readonly idBytes: number;
  private readonly nowFn: () => number;
  private readonly matchEmptyScope: boolean;
  private readonly map = new Map<string, StoredChallenge<TMeta>>();
  private readonly timer: ReturnType<typeof setInterval> | undefined;
  private disposed = false;

  constructor(options?: ChallengeStoreOptions) {
    const rawTtl = options?.ttlMs;
    this.ttlMs = typeof rawTtl === 'number' && Number.isFinite(rawTtl) && rawTtl >= 0 ? rawTtl : 5 * 60_000;
    const rawMax = options?.maxEntries;
    this.maxEntries =
      typeof rawMax === 'number' && Number.isFinite(rawMax) ? Math.max(16, Math.floor(rawMax)) : 1024;
    this.prefix = options?.prefix ?? 'ch_';
    const rawIdBytes = options?.idBytes;
    this.idBytes =
      typeof rawIdBytes === 'number' && Number.isFinite(rawIdBytes) ? Math.max(8, Math.floor(rawIdBytes)) : 12;
    this.nowFn = options?.now ?? (() => Date.now());
    this.matchEmptyScope = options?.matchEmptyScope === true;

    const rawInterval = options?.sweepIntervalMs;
    const interval =
      typeof rawInterval === 'number' && Number.isFinite(rawInterval) ? rawInterval : 60_000;
    if (interval > 0) {
      this.timer = setInterval(() => this.sweep(), interval);
      this.timer.unref?.();
    }
  }

  get size(): number {
    return this.map.size;
  }

  issue(payload: string, scopeKey = '', meta?: TMeta): StoredChallenge<TMeta> {
    if (this.disposed) {
      throw new Error('ChallengeStore has been disposed');
    }
    this.sweep();
    while (this.map.size >= this.maxEntries) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey === undefined) break;
      this.map.delete(oldestKey);
    }

    const now = this.nowFn();
    const id = this.prefix + randomBytes(this.idBytes).toString('hex');
    const record: StoredChallenge<TMeta> = {
      id,
      hash: sha256Hex(payload),
      scopeKey,
      createdAt: now,
      expiresAt: now + this.ttlMs,
      ...(meta !== undefined ? { meta } : {}),
    };
    this.map.set(id, record);
    return { ...record };
  }

  /**
   * Consume a one-time challenge and return its attached metadata when valid.
   * Always removes expired or mismatched entries on verification attempt to prevent brute-force guessing.
   */
  consumeWithMeta(id: string | undefined, payload: string, scopeKey = ''): ChallengeConsumeResult<TMeta> {
    if (!id) return { ok: false };
    const found = this.map.get(id);
    if (!found) return { ok: false };
    this.map.delete(id);
    if (this.nowFn() >= found.expiresAt) return { ok: false };
    const scopeMatches = found.scopeKey === scopeKey || (this.matchEmptyScope && found.scopeKey === '');
    if (!scopeMatches) return { ok: false };
    if (!timingSafeHexEqual(found.hash, sha256Hex(payload))) return { ok: false };
    return found.meta !== undefined ? { ok: true, meta: found.meta } : { ok: true };
  }

  /**
   * Consume a one-time challenge.
   * Always removes expired or mismatched entries on verification attempt to prevent brute-force guessing.
   */
  consume(id: string | undefined, payload: string, scopeKey = ''): boolean {
    return this.consumeWithMeta(id, payload, scopeKey).ok;
  }

  sweep(): void {
    const now = this.nowFn();
    for (const [id, ch] of this.map) {
      if (now >= ch.expiresAt) {
        this.map.delete(id);
      }
    }
  }

  dispose(): void {
    this.disposed = true;
    if (this.timer) {
      clearInterval(this.timer);
    }
    this.map.clear();
  }
}
