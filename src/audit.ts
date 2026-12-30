/**
 * Rotating, redacted JSONL audit log backed by reverse chunked tail reads.
 */
import { appendJsonl, DEFAULT_AUDIT_MAX_BYTES, FILE_MODE, readJsonlTail } from './io.js';
import { redactText } from './redact.js';

export interface RotatingAuditLogOptions {
  /** Rotate audit file when it reaches this byte size (default 10 MiB). */
  maxBytes?: number;
  /** File permissions mode (default 0o600). */
  fileMode?: number;
  /** String field names to scrub with `redactText` before writing. */
  redactFields?: readonly string[];
  /** Optional max character length per redacted string field (default 1000; 0 disables truncation). */
  maxFieldLength?: number;
}

export class RotatingAuditLog<T extends Record<string, unknown>> {
  readonly filePath: string;
  private readonly maxBytes: number;
  private readonly fileMode: number;
  private readonly redactFields: readonly string[];
  private readonly maxFieldLength: number;

  constructor(filePath: string, options?: RotatingAuditLogOptions) {
    this.filePath = filePath;
    this.maxBytes = options?.maxBytes ?? DEFAULT_AUDIT_MAX_BYTES;
    this.fileMode = options?.fileMode ?? FILE_MODE;
    this.redactFields = options?.redactFields ?? ['command', 'statement', 'detail', 'error'];
    this.maxFieldLength = options?.maxFieldLength ?? 1000;
  }

  append(entry: T, extraSecrets?: readonly string[]): T {
    const sanitized: Record<string, unknown> = { ...entry };
    for (const field of this.redactFields) {
      const val = sanitized[field];
      if (typeof val === 'string' && val.length > 0) {
        let cleaned = redactText(val, extraSecrets);
        if (this.maxFieldLength > 0 && cleaned.length > this.maxFieldLength) {
          let cut = this.maxFieldLength;
          const lastCode = cleaned.charCodeAt(cut - 1);
          // Avoid splitting a UTF-16 surrogate pair (e.g. emoji) into a lone high surrogate
          if (lastCode >= 0xd800 && lastCode <= 0xdbff && cut > 0) {
            cut -= 1;
          }
          cleaned = cleaned.slice(0, cut) + '…';
        }
        sanitized[field] = cleaned;
      }
    }
    appendJsonl(this.filePath, sanitized, { mode: this.fileMode, maxBytes: this.maxBytes });
    return sanitized as T;
  }

  tail(
    limit = 200,
    options?: {
      filter?: (entry: T) => boolean;
      newestFirst?: boolean;
      maxScanLines?: number;
      /** Backfill from `<filePath>.1` when the current file has fewer than `limit` matches (default true). */
      includeRotated?: boolean;
    },
  ): T[] {
    if (limit <= 0) return [];
    const newestFirst = options?.newestFirst ?? false;
    const current = readJsonlTail<T>(this.filePath, {
      limit,
      filter: options?.filter,
      newestFirst: true,
      maxScanLines: options?.maxScanLines,
    });
    let combined = current;
    if (options?.includeRotated !== false && current.length < limit) {
      const remaining = limit - current.length;
      const older = readJsonlTail<T>(`${this.filePath}.1`, {
        limit: remaining,
        filter: options?.filter,
        newestFirst: true,
        maxScanLines: options?.maxScanLines,
      });
      if (older.length > 0) {
        combined = [...current, ...older];
      }
    }
    return newestFirst ? combined : combined.reverse();
  }
}
