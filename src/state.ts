/**
 * Persistent atomic JSON state & project-scoped config stores (`0600` by default).
 *
 * Designed for MCP App server-side UI state (`ui-state.json`, since sandboxed iframes lack
 * durable `localStorage`) and per-workspace configuration maps (`{ configs: Record<projectKey, T> }`).
 */
import * as path from 'node:path';
import { FILE_MODE, readJson, writeJsonAtomic } from './io.js';
import { normalizeProjectKey } from './mcp.js';

export interface JsonStateStoreOptions<T extends object> {
  /** Factory returning default state values (used on missing/corrupt files). */
  defaults: () => T;
  /** Optional sanitizer applied on read to validate and coerce persisted JSON. */
  sanitize?: (raw: Partial<T>) => T;
  /** Optional merge strategy for `patch(update)` (defaults to shallow object spread `{ ...prev, ...update }`). */
  merge?: (prev: T, update: Partial<T>) => T;
  /** Optional normalizer/clamping hook applied right before writing to disk. */
  beforeSave?: (next: T) => T;
  /** File permissions mode (default `0o600`). */
  fileMode?: number;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Atomic JSON state store for plugin UI state and preferences.
 */
export class JsonStateStore<T extends object> {
  readonly filePath: string;
  private readonly defaults: () => T;
  private readonly sanitize?: (raw: Partial<T>) => T;
  private readonly merge?: (prev: T, update: Partial<T>) => T;
  private readonly beforeSave?: (next: T) => T;
  private readonly fileMode: number;

  constructor(filePath: string, options: JsonStateStoreOptions<T>) {
    this.filePath = filePath;
    this.defaults = options.defaults;
    this.sanitize = options.sanitize;
    this.merge = options.merge;
    this.beforeSave = options.beforeSave;
    this.fileMode = options.fileMode ?? FILE_MODE;
  }

  get(): T {
    const raw = readJson<unknown>(this.filePath, undefined);
    if (raw === undefined) {
      const defaults = this.defaults();
      return this.sanitize ? this.sanitize(defaults) : defaults;
    }
    const safeRaw = isPlainObject(raw) ? (raw as Partial<T>) : {};
    if (this.sanitize) {
      return this.sanitize(safeRaw);
    }
    return { ...this.defaults(), ...safeRaw };
  }

  set(next: T): T {
    const normalized = this.beforeSave ? this.beforeSave(next) : next;
    writeJsonAtomic(this.filePath, normalized, this.fileMode);
    return normalized;
  }

  patch(update: Partial<T>): T {
    const prev = this.get();
    const merged = this.merge ? this.merge(prev, update) : { ...prev, ...update };
    return this.set(merged);
  }

  update(mutator: (current: T) => T): T {
    return this.set(mutator(this.get()));
  }
}

export interface ProjectConfigStoreOptions<T extends object> {
  /** Factory returning default config for an unconfigured project. */
  defaults: () => T;
  /** Optional sanitizer applied on read. */
  sanitize?: (raw: Partial<T>) => T;
  /** File permissions mode (default `0o600`). */
  fileMode?: number;
  /** Override filename when constructor receives a directory path (default `'project-config.json'`). */
  fileName?: string;
}

interface ProjectConfigFile<T> {
  configs: Record<string, T>;
}

/**
 * Atomic per-project JSON config map (`{ configs: Record<normalizedProjectKey, T> }`).
 */
export class ProjectConfigStore<T extends object> {
  readonly filePath: string;
  private readonly defaults: () => T;
  private readonly sanitize?: (raw: Partial<T>) => T;
  private readonly fileMode: number;

  constructor(dirOrFile: string, options: ProjectConfigStoreOptions<T>) {
    this.filePath = dirOrFile.toLowerCase().endsWith('.json')
      ? dirOrFile
      : path.join(dirOrFile, options.fileName ?? 'project-config.json');
    this.defaults = options.defaults;
    this.sanitize = options.sanitize;
    this.fileMode = options.fileMode ?? FILE_MODE;
  }

  private load(): ProjectConfigFile<T> {
    const raw = readJson<unknown>(this.filePath, { configs: {} });
    const configs = Object.create(null) as Record<string, T>;
    if (isPlainObject(raw) && isPlainObject(raw.configs)) {
      for (const [k, v] of Object.entries(raw.configs)) {
        if (!isPlainObject(v)) continue;
        const normKey = normalizeProjectKey(k);
        if (!normKey) continue;
        configs[normKey] = v as T;
      }
    }
    return { configs };
  }

  private save(data: ProjectConfigFile<T>): void {
    writeJsonAtomic(this.filePath, data, this.fileMode);
  }

  get(projectPath: string): T {
    const key = normalizeProjectKey(projectPath);
    const configs = this.load().configs;
    const raw = key && Object.hasOwn(configs, key) ? configs[key] : undefined;
    if (!isPlainObject(raw)) {
      return this.defaults();
    }
    return this.sanitize ? this.sanitize(raw as Partial<T>) : { ...this.defaults(), ...(raw as Partial<T>) };
  }

  set(projectPath: string, config: T): T {
    const key = normalizeProjectKey(projectPath);
    if (!key) throw new Error('projectPath must not be empty');
    const data = this.load();
    const saved = this.sanitize ? this.sanitize(config) : { ...config };
    data.configs[key] = saved;
    this.save(data);
    return saved;
  }

  patch(projectPath: string, update: Partial<T>): T {
    const key = normalizeProjectKey(projectPath);
    if (!key) throw new Error('projectPath must not be empty');
    const data = this.load();
    const raw = Object.hasOwn(data.configs, key) ? data.configs[key] : undefined;
    const prev = isPlainObject(raw)
      ? this.sanitize
        ? this.sanitize(raw as Partial<T>)
        : { ...this.defaults(), ...(raw as Partial<T>) }
      : this.defaults();
    const next = { ...prev, ...update };
    const saved = this.sanitize ? this.sanitize(next) : next;
    data.configs[key] = saved;
    this.save(data);
    return saved;
  }

  delete(projectPath: string): boolean {
    const key = normalizeProjectKey(projectPath);
    if (!key) return false;
    const data = this.load();
    if (!Object.hasOwn(data.configs, key)) return false;
    delete data.configs[key];
    this.save(data);
    return true;
  }

  listProjects(): string[] {
    return Object.keys(this.load().configs).sort();
  }
}
