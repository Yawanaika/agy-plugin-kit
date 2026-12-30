/**
 * Project-scoped & ancestor-inheriting authorization stores (`grants.json`, mode 0600).
 *
 * Provides two complementary grant engines sharing canonical path normalization and
 * deepest-ancestor resolution:
 * - `PolicyGrantStore`: hybrid rule-map model (`globalDefault` + per-project target/`*`
 *   rules `'rw' | 'ro' | 'deny'` + protected environment fallback such as `prod -> none`).
 * - `ResourceGrantStore`: explicit per-resource allowlist model (`grants[projectKey]`
 *   arrays of `{ [idField], mode: 'ro' | 'rw', grantedAt }`) with global `'*'` fallback.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { FILE_MODE, readJson, writeJsonAtomic } from './io.js';
import {
  GLOBAL_PROJECT_KEY,
  isSameOrSubpath,
  normalizeProjectKey,
} from './mcp.js';

export { GLOBAL_PROJECT_KEY };

export type AccessMode = 'ro' | 'rw';
export type GrantLevel = 'none' | 'ro' | 'rw';
export type GrantRuleValue = 'rw' | 'ro' | 'deny';

export interface PolicyGrantsConfig {
  globalDefault: GrantLevel;
  projects: Record<string, Record<string, GrantRuleValue>>;
}

export interface PolicyGrantStoreOptions {
  /** Override filename when constructor receives a directory path (default `'grants.json'`). */
  fileName?: string;
  /** Default global fallback level on fresh installs (default `'ro'`). */
  defaultGlobalLevel?: GrantLevel;
  /**
   * Environment names (case-insensitive) that default to `'none'` unless explicitly
   * authorized by a project or global rule (default `['prod', 'production']`).
   */
  restrictedEnvironments?: readonly string[];
  /** File mode for persisted grants file (default `0o600`). */
  fileMode?: number;
}

function resolveGrantsFilePath(dirOrFile: string, defaultFileName: string): string {
  return dirOrFile.toLowerCase().endsWith('.json') ? dirOrFile : path.join(dirOrFile, defaultFileName);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function ruleToLevel(rule: GrantRuleValue): GrantLevel {
  return rule === 'deny' ? 'none' : rule;
}

/**
 * Match the deepest ancestor among already-normalized project keys without re-running `normalizeProjectKey`.
 */
function matchDeepestNormalizedKey(normalizedKeys: Iterable<string>, normTarget: string): string | undefined {
  if (!normTarget || normTarget === GLOBAL_PROJECT_KEY) return undefined;
  let bestKey: string | undefined;
  let bestLen = -1;
  for (const normKey of normalizedKeys) {
    if (!normKey || normKey === GLOBAL_PROJECT_KEY) continue;
    if (isSameOrSubpath(normTarget, normKey) && normKey.length > bestLen) {
      bestKey = normKey;
      bestLen = normKey.length;
    }
  }
  return bestKey;
}

interface FileStatCache<T> {
  mtimeMs: number;
  size: number;
  ino: number;
  data: T;
}

/**
 * Normalize a project key for policy grants, collapsing empty/whitespace strings to `'*'`.
 */
export function normalizePolicyProjectKey(raw: string): string {
  const norm = normalizeProjectKey(raw);
  return norm === '' ? GLOBAL_PROJECT_KEY : norm;
}

/**
 * Hybrid Project & Global Authorization Store (`grants.json`).
 *
 * Resolution priority (most specific wins):
 * 1. Matching project/ancestor paths walked deepest-to-shallowest: at each path level, explicit target rule first, then `'*'`
 * 2. Global `'*'` project overrides -> explicit target rule, then `'*'`
 * 3. Restricted environment fallback (e.g. `environment: 'prod'` -> `'none'`)
 * 4. `globalDefault` (defaults to `'ro'` for fresh installs; preserves saved preferences)
 */
export class PolicyGrantStore {
  readonly filePath: string;
  private readonly defaultGlobalLevel: GrantLevel;
  private readonly restrictedEnvs: ReadonlySet<string>;
  private readonly fileMode: number;
  private cache: FileStatCache<PolicyGrantsConfig> | null = null;

  constructor(dirOrFile: string, options?: PolicyGrantStoreOptions) {
    this.filePath = resolveGrantsFilePath(dirOrFile, options?.fileName ?? 'grants.json');
    this.defaultGlobalLevel = options?.defaultGlobalLevel ?? 'ro';
    const envs = options?.restrictedEnvironments ?? ['prod', 'production'];
    this.restrictedEnvs = new Set(envs.map((e) => e.trim().toLowerCase()).filter(Boolean));
    this.fileMode = options?.fileMode ?? FILE_MODE;
  }

  private isRestrictedEnvironment(env?: string): boolean {
    if (!env || this.restrictedEnvs.size === 0) return false;
    return this.restrictedEnvs.has(env.trim().toLowerCase());
  }

  private cloneConfig(cfg: PolicyGrantsConfig): PolicyGrantsConfig {
    const projects = Object.create(null) as Record<string, Record<string, GrantRuleValue>>;
    for (const [k, rules] of Object.entries(cfg.projects)) {
      const copy = Object.create(null) as Record<string, GrantRuleValue>;
      for (const [t, level] of Object.entries(rules)) {
        copy[t] = level;
      }
      projects[k] = copy;
    }
    return { globalDefault: cfg.globalDefault, projects };
  }

  private loadCached(): PolicyGrantsConfig {
    let stat: fs.Stats | null = null;
    try {
      stat = fs.statSync(this.filePath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        this.cache = null;
        return { globalDefault: this.defaultGlobalLevel, projects: Object.create(null) };
      }
    }

    if (
      stat &&
      this.cache &&
      this.cache.mtimeMs === stat.mtimeMs &&
      this.cache.size === stat.size &&
      this.cache.ino === stat.ino
    ) {
      return this.cache.data;
    }

    const fallback: PolicyGrantsConfig = { globalDefault: this.defaultGlobalLevel, projects: Object.create(null) };
    const raw = readJson<unknown>(this.filePath, fallback);
    const obj = isPlainObject(raw) ? raw : {};
    const globalDefault: GrantLevel =
      obj.globalDefault === 'ro' || obj.globalDefault === 'none' || obj.globalDefault === 'rw'
        ? obj.globalDefault
        : this.defaultGlobalLevel;

    const projects = Object.create(null) as Record<string, Record<string, GrantRuleValue>>;
    if (isPlainObject(obj.projects)) {
      for (const [k, v] of Object.entries(obj.projects)) {
        if (!isPlainObject(v)) continue;
        const normKey = normalizePolicyProjectKey(k);
        const cleanRules = Object.create(null) as Record<string, GrantRuleValue>;
        for (const [target, rule] of Object.entries(v)) {
          const cleanTarget = target.trim();
          if (!cleanTarget) continue;
          if (rule === 'rw' || rule === 'ro' || rule === 'deny') {
            cleanRules[cleanTarget] = rule;
          }
        }
        if (Object.keys(cleanRules).length > 0) {
          const existing = Object.hasOwn(projects, normKey) ? projects[normKey]! : Object.create(null);
          projects[normKey] = Object.assign(Object.create(null), existing, cleanRules);
        }
      }
    }
    const parsed: PolicyGrantsConfig = { globalDefault, projects };
    if (stat) {
      this.cache = { mtimeMs: stat.mtimeMs, size: stat.size, ino: stat.ino, data: parsed };
    } else {
      this.cache = null;
    }
    return parsed;
  }

  getConfig(): PolicyGrantsConfig {
    return this.cloneConfig(this.loadCached());
  }

  private save(cfg: PolicyGrantsConfig): void {
    writeJsonAtomic(this.filePath, cfg, this.fileMode);
    this.cache = null;
  }

  listProjects(): string[] {
    return Object.keys(this.loadCached().projects).sort();
  }

  setGlobalDefault(level: GrantLevel): PolicyGrantsConfig {
    const cfg = this.getConfig();
    cfg.globalDefault = level;
    this.save(cfg);
    return cfg;
  }

  setGrant(projectKey: string, targetOrWildcard: string, level: GrantRuleValue): PolicyGrantsConfig {
    const target = targetOrWildcard.trim();
    if (!target) {
      throw new Error('targetOrWildcard must not be empty (use "*" explicitly for wildcard rules)');
    }
    const cfg = this.getConfig();
    const normProject = normalizePolicyProjectKey(projectKey);
    if (!Object.hasOwn(cfg.projects, normProject)) {
      cfg.projects[normProject] = Object.create(null) as Record<string, GrantRuleValue>;
    }
    cfg.projects[normProject]![target] = level;
    this.save(cfg);
    return cfg;
  }

  removeGrant(projectKey: string, targetOrWildcard: string): PolicyGrantsConfig {
    const target = targetOrWildcard.trim();
    if (!target) {
      throw new Error('targetOrWildcard must not be empty (use "*" explicitly for wildcard rules)');
    }
    const cfg = this.getConfig();
    const normProject = normalizePolicyProjectKey(projectKey);
    if (Object.hasOwn(cfg.projects, normProject)) {
      delete cfg.projects[normProject]![target];
      if (Object.keys(cfg.projects[normProject]!).length === 0) {
        delete cfg.projects[normProject];
      }
    }
    this.save(cfg);
    return cfg;
  }

  effectiveGrant(projectKey: string, rawTarget: string, options?: { environment?: string }): GrantLevel {
    const cfg = this.loadCached();
    const normProject = normalizePolicyProjectKey(projectKey);
    const target = rawTarget.trim();

    if (normProject !== GLOBAL_PROJECT_KEY) {
      // 1. Walk matching project/ancestor paths deepest-to-shallowest:
      //    at each path level, check explicit target rule first, then wildcard '*'
      const matchingProjects = Object.keys(cfg.projects)
        .filter((k) => k !== GLOBAL_PROJECT_KEY && isSameOrSubpath(normProject, k))
        .sort((a, b) => b.length - a.length);

      for (const mk of matchingProjects) {
        const rules = cfg.projects[mk];
        if (!rules) continue;
        if (target !== '' && Object.hasOwn(rules, target)) {
          return ruleToLevel(rules[target]!);
        }
        if (Object.hasOwn(rules, '*')) {
          return ruleToLevel(rules['*']!);
        }
      }
    }

    // 2. Global '*' explicit overrides
    const globalRules = Object.hasOwn(cfg.projects, GLOBAL_PROJECT_KEY) ? cfg.projects[GLOBAL_PROJECT_KEY] : undefined;
    if (globalRules) {
      if (target !== '' && Object.hasOwn(globalRules, target)) return ruleToLevel(globalRules[target]!);
      if (Object.hasOwn(globalRules, '*')) return ruleToLevel(globalRules['*']!);
    }

    // 3. Restricted environment protection (e.g. ungranted 'prod' defaults to 'none')
    if (this.isRestrictedEnvironment(options?.environment)) {
      return 'none';
    }

    // 4. Global default fallback
    return cfg.globalDefault;
  }
}

export type ResourceGrantEntry<TIdField extends string = 'resourceId'> = Record<TIdField, string> & {
  mode: AccessMode;
  grantedAt: string;
};

export type ResourceGrantView<TIdField extends string = 'resourceId'> = Record<TIdField, string> & {
  mode: AccessMode;
  scope?: 'project' | 'global';
};

export interface ResourceGrantStoreOptions<TIdField extends string = 'resourceId'> {
  /** Property name storing the resource ID inside each persisted grant entry (default `'resourceId'`). */
  idField?: TIdField;
  /** Override filename when constructor receives a directory path (default `'grants.json'`). */
  fileName?: string;
  /** File mode for persisted grants file (default `0o600`). */
  fileMode?: number;
}

interface RawResourceGrantsFile<TIdField extends string> {
  grants: Record<string, ResourceGrantEntry<TIdField>[]>;
}

/**
 * Explicit per-resource allowlist grant store (`grants.json`).
 *
 * Resolution priority: deepest matching project/ancestor path containing a grant for the
 * target resource > shallower ancestor > global `'*'` fallback > `undefined` (denied).
 */
export class ResourceGrantStore<TIdField extends string = 'resourceId'> {
  readonly filePath: string;
  private readonly idField: TIdField;
  private readonly fileMode: number;
  private cache: FileStatCache<RawResourceGrantsFile<TIdField>> | null = null;

  constructor(dirOrFile: string, options?: ResourceGrantStoreOptions<TIdField>) {
    this.filePath = resolveGrantsFilePath(dirOrFile, options?.fileName ?? 'grants.json');
    this.idField = (options?.idField ?? 'resourceId') as TIdField;
    this.fileMode = options?.fileMode ?? FILE_MODE;
  }

  private mergeLists(
    a: ResourceGrantEntry<TIdField>[],
    b: ResourceGrantEntry<TIdField>[],
  ): ResourceGrantEntry<TIdField>[] {
    const map = new Map<string, ResourceGrantEntry<TIdField>>();
    for (const g of [...a, ...b]) {
      if (!isPlainObject(g)) continue;
      const id = g[this.idField];
      const modeVal = g.mode;
      if (typeof id !== 'string' || id.trim() === '') continue;
      if (modeVal !== 'ro' && modeVal !== 'rw') continue;
      const grantedAt = typeof g.grantedAt === 'string' ? g.grantedAt : '';
      const entry = {
        [this.idField]: id,
        mode: modeVal,
        grantedAt,
      } as ResourceGrantEntry<TIdField>;
      const prev = map.get(id);
      if (!prev) {
        map.set(id, entry);
        continue;
      }
      const prevTime = prev.grantedAt ? Date.parse(prev.grantedAt) : Number.NaN;
      const nextTime = entry.grantedAt ? Date.parse(entry.grantedAt) : Number.NaN;
      const prevValid = Number.isFinite(prevTime);
      const nextValid = Number.isFinite(nextTime);

      if (prevValid && nextValid && prevTime !== nextTime) {
        if (nextTime > prevTime) {
          map.set(id, entry);
        }
      } else if (nextValid && !prevValid) {
        map.set(id, entry);
      } else if (prevValid && !nextValid) {
        // keep prev
      } else if (prev.grantedAt !== entry.grantedAt) {
        if (entry.grantedAt > prev.grantedAt) {
          map.set(id, entry);
        }
      } else {
        // Timestamps are equal or both missing -> tie-break 'rw' > 'ro'
        const mode: AccessMode = prev.mode === 'rw' || entry.mode === 'rw' ? 'rw' : 'ro';
        map.set(id, { ...prev, mode });
      }
    }
    return [...map.values()];
  }

  private cloneData(data: RawResourceGrantsFile<TIdField>): RawResourceGrantsFile<TIdField> {
    const grants = Object.create(null) as Record<string, ResourceGrantEntry<TIdField>[]>;
    for (const [k, list] of Object.entries(data.grants)) {
      grants[k] = list.map((g) => ({ ...g }));
    }
    return { grants };
  }

  private loadCached(): RawResourceGrantsFile<TIdField> {
    let stat: fs.Stats | null = null;
    try {
      stat = fs.statSync(this.filePath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        this.cache = null;
        return { grants: Object.create(null) as Record<string, ResourceGrantEntry<TIdField>[]> };
      }
    }

    if (
      stat &&
      this.cache &&
      this.cache.mtimeMs === stat.mtimeMs &&
      this.cache.size === stat.size &&
      this.cache.ino === stat.ino
    ) {
      return this.cache.data;
    }

    const raw = readJson<unknown>(this.filePath, { grants: {} });
    const grants = Object.create(null) as Record<string, ResourceGrantEntry<TIdField>[]>;
    if (isPlainObject(raw) && isPlainObject(raw.grants)) {
      for (const [k, list] of Object.entries(raw.grants)) {
        if (!Array.isArray(list)) continue;
        const key = k === GLOBAL_PROJECT_KEY ? GLOBAL_PROJECT_KEY : normalizeProjectKey(k);
        if (!key) continue;
        const prev = Object.hasOwn(grants, key) ? grants[key]! : [];
        const merged = this.mergeLists(prev, list as ResourceGrantEntry<TIdField>[]);
        if (merged.length > 0) {
          grants[key] = merged;
        }
      }
    }
    const parsed: RawResourceGrantsFile<TIdField> = { grants };
    if (stat) {
      this.cache = { mtimeMs: stat.mtimeMs, size: stat.size, ino: stat.ino, data: parsed };
    } else {
      this.cache = null;
    }
    return parsed;
  }

  private load(): RawResourceGrantsFile<TIdField> {
    return this.cloneData(this.loadCached());
  }

  private save(data: RawResourceGrantsFile<TIdField>): void {
    writeJsonAtomic(this.filePath, data, this.fileMode);
    this.cache = null;
  }

  private makeView(id: string, mode: AccessMode, scope?: 'project' | 'global'): ResourceGrantView<TIdField> {
    return {
      [this.idField]: id,
      mode,
      ...(scope !== undefined ? { scope } : {}),
    } as ResourceGrantView<TIdField>;
  }

  /** List all project keys that have explicit grant entries. */
  listProjects(): string[] {
    return Object.keys(this.loadCached().grants).sort();
  }

  /** Direct explicit grants configured on `projectKey` (excluding ancestor/global inheritance). */
  directGrantsFor(projectKey: string): Array<Record<TIdField, string> & { mode: AccessMode }> {
    const key = normalizeProjectKey(projectKey);
    if (!key) return [];
    const data = this.loadCached().grants;
    const list = Object.hasOwn(data, key) ? data[key]! : [];
    return list.map(
      (g) => ({ [this.idField]: g[this.idField], mode: g.mode }) as Record<TIdField, string> & { mode: AccessMode },
    );
  }

  /** Effective grants for `projectKey` (global `'*'` + ancestor paths shallow-to-deep + exact project). */
  grantsFor(projectKey: string): Array<Record<TIdField, string> & { mode: AccessMode; scope: 'project' | 'global' }> {
    const data = this.loadCached().grants;
    const key = normalizeProjectKey(projectKey);
    if (!key) return [];

    const globalList = Object.hasOwn(data, GLOBAL_PROJECT_KEY) ? data[GLOBAL_PROJECT_KEY]! : [];
    const map = new Map<string, Record<TIdField, string> & { mode: AccessMode; scope: 'project' | 'global' }>();
    if (key !== GLOBAL_PROJECT_KEY) {
      for (const g of globalList) {
        const id = g[this.idField];
        map.set(id, this.makeView(id, g.mode, 'global') as Record<TIdField, string> & { mode: AccessMode; scope: 'project' | 'global' });
      }
      const matchingKeys = Object.keys(data)
        .filter((k) => k !== GLOBAL_PROJECT_KEY && isSameOrSubpath(key, k))
        .sort((a, b) => a.length - b.length);
      for (const mk of matchingKeys) {
        for (const g of data[mk] ?? []) {
          const id = g[this.idField];
          map.set(id, this.makeView(id, g.mode, 'project') as Record<TIdField, string> & { mode: AccessMode; scope: 'project' | 'global' });
        }
      }
      return [...map.values()];
    }

    for (const g of globalList) {
      const id = g[this.idField];
      map.set(id, this.makeView(id, g.mode, 'global') as Record<TIdField, string> & { mode: AccessMode; scope: 'project' | 'global' });
    }
    return [...map.values()];
  }

  grant(projectKey: string, resourceId: string, mode: AccessMode): void {
    const key = normalizeProjectKey(projectKey);
    if (!key) throw new Error('projectKey must not be empty');
    const cleanId = resourceId.trim();
    if (!cleanId) throw new Error('resourceId must not be empty');
    const data = this.load();
    const list = Object.hasOwn(data.grants, key) ? data.grants[key]! : [];
    const existing = list.find((g) => g[this.idField] === cleanId);
    if (existing) {
      existing.mode = mode;
      existing.grantedAt = new Date().toISOString();
    } else {
      list.push({
        [this.idField]: cleanId,
        mode,
        grantedAt: new Date().toISOString(),
      } as ResourceGrantEntry<TIdField>);
    }
    data.grants[key] = list;
    this.save(data);
  }

  revoke(projectKey: string, resourceId: string): void {
    const key = normalizeProjectKey(projectKey);
    if (!key) return;
    const data = this.load();
    if (!Object.hasOwn(data.grants, key)) return;
    const list = data.grants[key]!;
    const next = list.filter((g) => g[this.idField] !== resourceId);
    if (next.length === list.length) return;
    if (next.length === 0) delete data.grants[key];
    else data.grants[key] = next;
    this.save(data);
  }

  check(projectKey: string, resourceId: string): AccessMode | undefined {
    const key = normalizeProjectKey(projectKey);
    if (!key) return undefined;
    const data = this.loadCached().grants;

    if (key !== GLOBAL_PROJECT_KEY) {
      // Only match project keys that explicitly configure `resourceId` so child grants for
      // a different resource never mask a parent directory's grant for `resourceId`.
      const candidateKeys = Object.keys(data).filter(
        (k) => k !== GLOBAL_PROJECT_KEY && (data[k] ?? []).some((g) => g[this.idField] === resourceId),
      );
      const deepestKey = matchDeepestNormalizedKey(candidateKeys, key);
      if (deepestKey !== undefined) {
        const modes = (data[deepestKey] ?? []).filter((g) => g[this.idField] === resourceId).map((g) => g.mode);
        if (modes.length > 0) return modes.includes('rw') ? 'rw' : 'ro';
      }
    }

    const globalList = Object.hasOwn(data, GLOBAL_PROJECT_KEY) ? data[GLOBAL_PROJECT_KEY]! : [];
    const globalModes = globalList
      .filter((g) => g[this.idField] === resourceId)
      .map((g) => g.mode);
    if (globalModes.length > 0) {
      return globalModes.includes('rw') ? 'rw' : 'ro';
    }
    return undefined;
  }

  removeResource(resourceId: string): void {
    const data = this.load();
    let dirty = false;
    for (const key of Object.keys(data.grants)) {
      const list = data.grants[key];
      if (!list) continue;
      const next = list.filter((g) => g[this.idField] !== resourceId);
      if (next.length !== list.length) {
        dirty = true;
        if (next.length === 0) delete data.grants[key];
        else data.grants[key] = next;
      }
    }
    if (dirty) this.save(data);
  }
}
