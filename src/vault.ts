/**
 * AES-256-GCM credential vault + scrypt-based encrypted export/import bundles.
 *
 * Uses Node's built-in `node:crypto` with a 32-byte master key stored in
 * `<dataDir>/.master.key` (mode 0600, created atomically with `wx` flag to
 * eliminate concurrent startup races), or overridden via an env var.
 *
 * Wire-compatible with agy-sshtool v1 SecretEnvelope & EncryptedExportBundle.
 */
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { chmodBestEffort, ensureDir, FILE_MODE } from './io.js';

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

  private readExistingKey(): Buffer {
    const raw = fs.readFileSync(this.keyPath, 'utf8').trim();
    const decoded = Buffer.from(raw, 'base64');
    if (decoded.length !== KEY_BYTES) {
      throw new Error(`Invalid master key in ${this.keyPath}`);
    }
    this.cachedKey = decoded;
    return decoded;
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

    ensureDir(path.dirname(this.keyPath));
    const created = randomBytes(KEY_BYTES);
    try {
      // Atomic exclusive create prevents two concurrent processes from overwriting each other's master key
      fs.writeFileSync(this.keyPath, created.toString('base64') + '\n', {
        encoding: 'utf8',
        mode: FILE_MODE,
        flag: 'wx',
      });
      chmodBestEffort(this.keyPath, FILE_MODE);
      this.cachedKey = created;
      return created;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'EEXIST') {
        return this.readExistingKey();
      }
      throw err;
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
  const format = (options?.format ?? 'agy-export-v1') as TFormat;
  const minLen = options?.minPassphraseLength ?? 8;
  if (!passphrase || passphrase.length < minLen) {
    throw new Error(`Export passphrase must be at least ${minLen} characters`);
  }
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const key = scryptSync(passphrase, salt, KEY_BYTES, SCRYPT_V2_OPTS);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(format, 'utf8'));
  const json = JSON.stringify(payload);
  const ciphertext = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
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

export function decryptExportBundle<T = unknown>(
  bundle: unknown,
  passphrase: string,
  options?: DecryptExportOptions,
): T {
  if (typeof bundle !== 'object' || bundle === null) {
    throw new Error('Invalid export bundle format');
  }
  const b = bundle as Partial<EncryptedExportBundle>;
  if (
    typeof b.format !== 'string' ||
    typeof b.salt !== 'string' ||
    typeof b.iv !== 'string' ||
    typeof b.tag !== 'string' ||
    typeof b.ciphertext !== 'string'
  ) {
    throw new Error('Unsupported or malformed export bundle');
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

  const key =
    b.kdf === 'scrypt-v2'
      ? scryptSync(passphrase, salt, KEY_BYTES, SCRYPT_V2_OPTS)
      : scryptSync(passphrase, salt, KEY_BYTES);

  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(b.format, 'utf8'));
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(Buffer.from(b.ciphertext, 'base64')), decipher.final()]).toString(
      'utf8',
    );
    return JSON.parse(plain) as T;
  } catch (err) {
    throw new Error('Failed to decrypt export bundle (wrong passphrase or corrupted file)', { cause: err });
  }
}
