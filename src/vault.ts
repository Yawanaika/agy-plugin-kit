/**
 * AES-256-GCM credential vault + scrypt-based encrypted export/import bundles.
 *
 * Uses Node's built-in `node:crypto` with a 32-byte master key stored in
 * `<dataDir>/.master.key` (mode 0600, created atomically with `wx` flag to
 * eliminate concurrent startup races), or overridden via an env var.
 *
 * Wire-compatible with agy-sshtool v1 SecretEnvelope & EncryptedExportBundle.
 */
import { createCipheriv, createDecipheriv, randomBytes, scrypt, scryptSync } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { chmodBestEffort, ensureDir, FILE_MODE, readJson, writeJsonAtomic } from './io.js';

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function scryptAsync(
  passphrase: string,
  salt: Buffer,
  keylen: number,
  opts?: { N: number; r: number; p: number; maxmem: number },
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const cb = (err: Error | null, derivedKey: Buffer) => {
      if (err) reject(err);
      else resolve(derivedKey);
    };
    if (opts) scrypt(passphrase, salt, keylen, opts, cb);
    else scrypt(passphrase, salt, keylen, cb);
  });
}

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const SALT_BYTES = 16;

// Strengthened scrypt parameters for new bundles (N=32768, r=8, p=1, maxmem=64 MiB)
const SCRYPT_V2_OPTS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 } as const;

export interface SecretEnvelope {
  version: 1;
  algorithm: 'aes-256-gcm';
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface SecretVault {
  encrypt(value: string, context: string): SecretEnvelope;
  decrypt(envelope: SecretEnvelope, context: string): string;
}

export function isSecretEnvelope(value: unknown): value is SecretEnvelope {
  if (typeof value !== 'object' || value === null) return false;
  const e = value as Record<string, unknown>;
  return (
    e.version === 1 &&
    e.algorithm === 'aes-256-gcm' &&
    typeof e.iv === 'string' &&
    typeof e.tag === 'string' &&
    typeof e.ciphertext === 'string'
  );
}

export interface FileSecretVaultOptions {
  /** Optional env var name holding a base64 32-byte master key (e.g. `AGY_SSHTOOL_MASTER_KEY`). */
  envKeyName?: string;
  /** Key filename inside dataDir (default `.master.key`). */
  keyFileName?: string;
}

export class FileSecretVault implements SecretVault {
  private readonly keyPath: string;
  private readonly envKeyName?: string;
  private cachedKey: Buffer | undefined;

  constructor(dataDir: string, options?: FileSecretVaultOptions) {
    this.keyPath = path.join(dataDir, options?.keyFileName ?? '.master.key');
    this.envKeyName = options?.envKeyName;
  }

  encrypt(value: string, context: string): SecretEnvelope {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.loadOrCreateMasterKey(true), iv);
    cipher.setAAD(Buffer.from(context, 'utf8'));
    const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
    return {
      version: 1,
      algorithm: 'aes-256-gcm',
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  }

  decrypt(envelope: SecretEnvelope, context: string): string {
    if (!isSecretEnvelope(envelope)) {
      throw new Error('Stored secret envelope is malformed');
    }
    const iv = Buffer.from(envelope.iv, 'base64');
    const tag = Buffer.from(envelope.tag, 'base64');
    if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
      throw new Error('Stored secret envelope is malformed');
    }
    try {
      const decipher = createDecipheriv('aes-256-gcm', this.loadOrCreateMasterKey(false), iv);
      decipher.setAAD(Buffer.from(context, 'utf8'));
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, 'base64')), decipher.final()]).toString(
        'utf8',
      );
    } catch (err) {
      throw new Error('Stored secret could not be decrypted; re-enter credentials or restore the master key', {
        cause: err,
      });
    }
  }

  /** Zero out the in-memory cached master key buffer. */
  dispose(): void {
    if (this.cachedKey) {
      this.cachedKey.fill(0);
      this.cachedKey = undefined;
    }
  }

  private readExistingKey(): Buffer {
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const raw = fs.readFileSync(this.keyPath, 'utf8').trim();
      if (raw === '' && attempt < 4) {
        // Brief spin in case a concurrent process just created the key file
        const end = Date.now() + 15 * (attempt + 1);
        while (Date.now() < end) {
          // spin
        }
        continue;
      }
      const decoded = Buffer.from(raw, 'base64');
      if (decoded.length !== KEY_BYTES) {
        throw new Error(`Invalid master key in ${this.keyPath}`);
      }
      this.cachedKey = decoded;
      return decoded;
    }
    throw new Error(`Invalid master key in ${this.keyPath}`);
  }

  private loadOrCreateMasterKey(allowCreate: boolean): Buffer {
    if (this.cachedKey) return this.cachedKey;

    if (this.envKeyName) {
      const envKey = process.env[this.envKeyName]?.trim();
      if (envKey) {
        const decoded = Buffer.from(envKey, 'base64');
        if (decoded.length !== KEY_BYTES) {
          throw new Error(`${this.envKeyName} must be a base64-encoded 32-byte key`);
        }
        this.cachedKey = decoded;
        return decoded;
      }
    }

    if (fs.existsSync(this.keyPath)) {
      return this.readExistingKey();
    }

    if (!allowCreate) {
      throw new Error(`Master key not found at ${this.keyPath}; stored secrets cannot be decrypted`);
    }

    const dir = path.dirname(this.keyPath);
    ensureDir(dir);
    const created = randomBytes(KEY_BYTES);
    const content = created.toString('base64') + '\n';
    // Write complete content to a private temp file first, then atomically link into keyPath
    // so concurrent readers never observe a 0-byte .master.key file.
    const tmpPath = path.join(dir, `.master.key.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
    try {
      fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: FILE_MODE });
      chmodBestEffort(tmpPath, FILE_MODE);
      try {
        fs.linkSync(tmpPath, this.keyPath);
        chmodBestEffort(this.keyPath, FILE_MODE);
        this.cachedKey = created;
        return created;
      } catch (linkErr) {
        const code = (linkErr as NodeJS.ErrnoException)?.code;
        if (code === 'EEXIST') {
          return this.readExistingKey();
        }
        // Fallback for filesystems that do not support hardlinks
        try {
          fs.writeFileSync(this.keyPath, content, { encoding: 'utf8', mode: FILE_MODE, flag: 'wx' });
          chmodBestEffort(this.keyPath, FILE_MODE);
          this.cachedKey = created;
          return created;
        } catch (wxErr) {
          if ((wxErr as NodeJS.ErrnoException)?.code === 'EEXIST') {
            return this.readExistingKey();
          }
          try {
            if (fs.existsSync(this.keyPath) && fs.statSync(this.keyPath).size === 0) {
              fs.rmSync(this.keyPath, { force: true });
            }
          } catch {
            // ignore
          }
          throw wxErr;
        }
      }
    } finally {
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // ignore
      }
    }
  }
}

export interface EncryptedExportBundle<TFormat extends string = string> {
  format: TFormat;
  kdf?: 'scrypt-v2';
  salt: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface EncryptExportOptions<TFormat extends string = string> {
  format?: TFormat;
  minPassphraseLength?: number;
}

export function encryptExportBundle<TFormat extends string = 'agy-export-v1'>(
  payload: unknown,
  passphrase: string,
  options?: EncryptExportOptions<TFormat>,
): EncryptedExportBundle<TFormat> {
  if (payload === undefined) {
    throw new Error('Export payload must not be undefined');
  }
  const format = (options?.format ?? 'agy-export-v1') as TFormat;
  const minLen = options?.minPassphraseLength ?? 8;
  if (!passphrase || passphrase.length < minLen) {
    throw new Error(`Export passphrase must be at least ${minLen} characters`);
  }
  const json = JSON.stringify(payload);
  if (json === undefined) {
    throw new Error('Export payload is not JSON-serializable');
  }
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const key = scryptSync(passphrase, salt, KEY_BYTES, SCRYPT_V2_OPTS);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(format, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  key.fill(0);
  return {
    format,
    kdf: 'scrypt-v2',
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

export async function encryptExportBundleAsync<TFormat extends string = 'agy-export-v1'>(
  payload: unknown,
  passphrase: string,
  options?: EncryptExportOptions<TFormat>,
): Promise<EncryptedExportBundle<TFormat>> {
  if (payload === undefined) {
    throw new Error('Export payload must not be undefined');
  }
  const format = (options?.format ?? 'agy-export-v1') as TFormat;
  const minLen = options?.minPassphraseLength ?? 8;
  if (!passphrase || passphrase.length < minLen) {
    throw new Error(`Export passphrase must be at least ${minLen} characters`);
  }
  const json = JSON.stringify(payload);
  if (json === undefined) {
    throw new Error('Export payload is not JSON-serializable');
  }
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const key = await scryptAsync(passphrase, salt, KEY_BYTES, SCRYPT_V2_OPTS);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(format, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  key.fill(0);
  return {
    format,
    kdf: 'scrypt-v2',
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

export interface DecryptExportOptions {
  expectedFormat?: string | readonly string[];
}

function parseAndValidateBundle(
  bundle: unknown,
  options?: DecryptExportOptions,
): { format: string; kdf: 'scrypt-v2' | 'scrypt-v1' | undefined; salt: Buffer; iv: Buffer; tag: Buffer; ciphertext: Buffer } {
  if (!isPlainObject(bundle)) {
    throw new Error('Invalid export bundle format');
  }
  const b = bundle as Record<string, unknown>;
  if (
    typeof b.format !== 'string' ||
    typeof b.salt !== 'string' ||
    typeof b.iv !== 'string' ||
    typeof b.tag !== 'string' ||
    typeof b.ciphertext !== 'string'
  ) {
    throw new Error('Unsupported or malformed export bundle');
  }

  if (b.kdf !== undefined && b.kdf !== 'scrypt-v1' && b.kdf !== 'scrypt-v2') {
    throw new Error(`Unsupported export bundle KDF: ${String(b.kdf)}`);
  }

  if (options?.expectedFormat !== undefined) {
    const allowed = Array.isArray(options.expectedFormat) ? options.expectedFormat : [options.expectedFormat];
    if (!allowed.includes(b.format)) {
      throw new Error(`Unsupported export bundle format: ${b.format}`);
    }
  }

  const salt = Buffer.from(b.salt, 'base64');
  const iv = Buffer.from(b.iv, 'base64');
  const tag = Buffer.from(b.tag, 'base64');
  if (salt.length < 8 || iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new Error('Export bundle cryptographic parameters are malformed');
  }
  return {
    format: b.format,
    kdf: b.kdf,
    salt,
    iv,
    tag,
    ciphertext: Buffer.from(b.ciphertext, 'base64'),
  };
}

export function decryptExportBundle<T = unknown>(
  bundle: unknown,
  passphrase: string,
  options?: DecryptExportOptions,
): T {
  const parsed = parseAndValidateBundle(bundle, options);
  const key =
    parsed.kdf === 'scrypt-v2'
      ? scryptSync(passphrase, parsed.salt, KEY_BYTES, SCRYPT_V2_OPTS)
      : scryptSync(passphrase, parsed.salt, KEY_BYTES);

  try {
    const decipher = createDecipheriv('aes-256-gcm', key, parsed.iv);
    decipher.setAAD(Buffer.from(parsed.format, 'utf8'));
    decipher.setAuthTag(parsed.tag);
    const plain = Buffer.concat([decipher.update(parsed.ciphertext), decipher.final()]).toString('utf8');
    return JSON.parse(plain) as T;
  } catch (err) {
    throw new Error('Failed to decrypt export bundle (wrong passphrase or corrupted file)', { cause: err });
  } finally {
    key.fill(0);
  }
}

export async function decryptExportBundleAsync<T = unknown>(
  bundle: unknown,
  passphrase: string,
  options?: DecryptExportOptions,
): Promise<T> {
  const parsed = parseAndValidateBundle(bundle, options);
  const key =
    parsed.kdf === 'scrypt-v2'
      ? await scryptAsync(passphrase, parsed.salt, KEY_BYTES, SCRYPT_V2_OPTS)
      : await scryptAsync(passphrase, parsed.salt, KEY_BYTES);

  try {
    const decipher = createDecipheriv('aes-256-gcm', key, parsed.iv);
    decipher.setAAD(Buffer.from(parsed.format, 'utf8'));
    decipher.setAuthTag(parsed.tag);
    const plain = Buffer.concat([decipher.update(parsed.ciphertext), decipher.final()]).toString('utf8');
    return JSON.parse(plain) as T;
  } catch (err) {
    throw new Error('Failed to decrypt export bundle (wrong passphrase or corrupted file)', { cause: err });
  } finally {
    key.fill(0);
  }
}

/**
 * Encrypt every defined string field in a flat record into a `SecretEnvelope`,
 * binding each field to its own AAD context string.
 */
export function encryptFieldMap(
  vault: SecretVault,
  fields: Record<string, string | undefined>,
  contextForField: (field: string) => string,
): Record<string, SecretEnvelope> {
  const out: Record<string, SecretEnvelope> = {};
  for (const [field, val] of Object.entries(fields)) {
    if (typeof val === 'string') {
      out[field] = vault.encrypt(val, contextForField(field));
    }
  }
  return out;
}

/**
 * Decrypt a map of `SecretEnvelope` values while transparently accepting legacy plaintext strings.
 */
export function decryptFieldMap(
  vault: SecretVault,
  rawFields: Record<string, unknown>,
  contextForField: (field: string) => string,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [field, val] of Object.entries(rawFields)) {
    if (isSecretEnvelope(val)) {
      out[field] = vault.decrypt(val, contextForField(field));
    } else if (typeof val === 'string') {
      out[field] = val;
    }
  }
  return out;
}

export interface EncryptedSecretMapStoreOptions {
  /** AAD prefix bound to every stored field as `<aadPrefix>:<recordId>:<field>`. */
  aadPrefix: string;
  /** Optional custom SecretVault implementation (defaults to `FileSecretVault`). */
  vault?: SecretVault;
  /** Optional master key env var name passed to default `FileSecretVault`. */
  envKeyName?: string;
  /** Override filename when constructor receives a directory path (default `'secrets.json'`). */
  fileName?: string;
  /** File mode for the secrets file (default `0o600`). */
  fileMode?: number;
}

type StoredSecretValue = string | SecretEnvelope | undefined;
type StoredSecretEntry = Record<string, StoredSecretValue>;

interface EncryptedSecretMapFile {
  version?: 2;
  secrets: Record<string, StoredSecretEntry>;
}

/**
 * Persistent AES-256-GCM encrypted map of per-record secret fields (`secrets.json`, mode `0600`).
 *
 * - Each field is bound to AAD `<aadPrefix>:<recordId>:<field>`.
 * - Legacy plaintext string values are transparently readable via `get()` and automatically
 *   upgraded to `SecretEnvelope` on the next write.
 */
export class EncryptedSecretMapStore<
  TEntry extends Record<string, string | undefined> = Record<string, string | undefined>,
> {
  readonly filePath: string;
  private readonly vault: SecretVault;
  private readonly aadPrefix: string;
  private readonly fileMode: number;

  constructor(dirOrFile: string, options: EncryptedSecretMapStoreOptions) {
    const isFile = dirOrFile.toLowerCase().endsWith('.json');
    this.filePath = isFile ? dirOrFile : path.join(dirOrFile, options.fileName ?? 'secrets.json');
    const vaultDir = isFile ? path.dirname(dirOrFile) : dirOrFile;
    this.vault = options.vault ?? new FileSecretVault(vaultDir, { envKeyName: options.envKeyName });
    this.aadPrefix = options.aadPrefix;
    this.fileMode = options.fileMode ?? FILE_MODE;
  }

  private legacyAadContext(id: string, field: string): string {
    return `${this.aadPrefix}:${id}:${field}`;
  }

  private aadContext(id: string, field: string): string {
    // Use unambiguous JSON tuple AAD when id/field contains ':' to prevent delimiter collisions,
    // while keeping standard '<prefix>:<id>:<field>' wire-compatible for normal IDs.
    if (id.includes(':') || field.includes(':')) {
      return JSON.stringify([this.aadPrefix, id, field]);
    }
    return this.legacyAadContext(id, field);
  }

  private loadRaw(): EncryptedSecretMapFile {
    const data = readJson<unknown>(this.filePath, { version: 2, secrets: {} });
    const secrets = Object.create(null) as Record<string, StoredSecretEntry>;
    if (isPlainObject(data) && isPlainObject(data.secrets)) {
      for (const [id, entry] of Object.entries(data.secrets)) {
        if (!isPlainObject(entry)) continue;
        const safeEntry = Object.create(null) as StoredSecretEntry;
        for (const [field, val] of Object.entries(entry)) {
          if (val !== undefined) safeEntry[field] = val as StoredSecretValue;
        }
        secrets[id] = safeEntry;
      }
    }
    return { version: 2, secrets };
  }

  private saveEncrypted(data: EncryptedSecretMapFile): void {
    const encrypted = Object.create(null) as Record<string, StoredSecretEntry>;
    for (const [id, entry] of Object.entries(data.secrets)) {
      if (!isPlainObject(entry)) continue;
      const outEntry = Object.create(null) as StoredSecretEntry;
      for (const [field, val] of Object.entries(entry)) {
        if (val === undefined) continue;
        if (isSecretEnvelope(val)) {
          outEntry[field] = val;
        } else if (typeof val === 'string') {
          outEntry[field] = this.vault.encrypt(val, this.aadContext(id, field));
        }
      }
      if (Object.keys(outEntry).length > 0) {
        encrypted[id] = outEntry;
      }
    }
    writeJsonAtomic(this.filePath, { version: 2, secrets: encrypted }, this.fileMode);
  }

  listIds(): string[] {
    return Object.keys(this.loadRaw().secrets).sort();
  }

  get(id: string): TEntry | undefined {
    const secrets = this.loadRaw().secrets;
    const raw = Object.hasOwn(secrets, id) ? secrets[id] : undefined;
    if (!isPlainObject(raw)) return undefined;
    const out: Record<string, string> = {};
    for (const [field, val] of Object.entries(raw)) {
      if (isSecretEnvelope(val)) {
        const primary = this.aadContext(id, field);
        const legacy = this.legacyAadContext(id, field);
        try {
          out[field] = this.vault.decrypt(val, primary);
        } catch (err) {
          if (primary !== legacy) {
            out[field] = this.vault.decrypt(val, legacy);
          } else {
            throw err;
          }
        }
      } else if (typeof val === 'string') {
        out[field] = val;
      }
    }
    return Object.keys(out).length > 0 ? (out as TEntry) : undefined;
  }

  set(id: string, patch: Partial<TEntry>): void {
    const data = this.loadRaw();
    const prevEntry = Object.hasOwn(data.secrets, id) ? data.secrets[id]! : undefined;
    const existing = Object.assign(Object.create(null), prevEntry) as StoredSecretEntry;
    for (const [field, val] of Object.entries(patch)) {
      if (val === undefined) {
        delete existing[field];
      } else if (typeof val === 'string') {
        existing[field] = this.vault.encrypt(val, this.aadContext(id, field));
      }
    }
    if (Object.keys(existing).length === 0) {
      delete data.secrets[id];
    } else {
      data.secrets[id] = existing;
    }
    this.saveEncrypted(data);
  }

  delete(id: string): void {
    const data = this.loadRaw();
    if (!Object.hasOwn(data.secrets, id)) return;
    delete data.secrets[id];
    this.saveEncrypted(data);
  }
}
