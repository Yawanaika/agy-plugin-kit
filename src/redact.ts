/**
 * Secret & credential redaction for logs, audit trails, and diagnostic exports.
 */
import * as os from 'node:os';

export interface RedactOptions {
  /** Additional literal secrets to scrub verbatim (lengths >= 4). */
  extraSecrets?: readonly string[];
  /** Replace user home directory path with `~` (default true). */
  redactHomeDir?: boolean;
}

/**
 * Redacts common credentials, API tokens, passwords in URLs / SQL / shell commands, and PEM private keys.
 */
export function redactText(input: string, extraSecretsOrOpts?: readonly string[] | RedactOptions): string {
  if (!input) return input;
  const opts: RedactOptions = Array.isArray(extraSecretsOrOpts)
    ? { extraSecrets: extraSecretsOrOpts }
    : ((extraSecretsOrOpts as RedactOptions | undefined) ?? {});

  let out = input;

  if (opts.redactHomeDir !== false) {
    try {
      const home = os.homedir();
      if (home && home.length > 1) {
        out = out.split(home).join('~');
      }
    } catch {
      // ignore if homedir unavailable
    }
  }

  out = out
    // PEM private key blocks
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      '[REDACTED_PRIVATE_KEY]',
    )
    // GitHub / npm / AWS / AI provider tokens
    .replace(/\b(ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|gh[ousr]_[A-Za-z0-9_]{20,})\b/g, '[REDACTED_GH_TOKEN]')
    .replace(/\b(npm_[A-Za-z0-9]{20,})\b/g, '[REDACTED_NPM_TOKEN]')
    .replace(/\b(AKIA[0-9A-Z]{16})\b/g, '[REDACTED_AWS_KEY]')
    .replace(/\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})\b/g, '[REDACTED_API_KEY]')
    // HTTP Authorization headers (Bearer / Basic)
    .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi, '$1[REDACTED]')
    .replace(/\b(Basic\s+)[A-Za-z0-9+/=]{6,}/gi, '$1[REDACTED]')
    // URL embedded credentials: scheme://user:pass@host
    .replace(/([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+):([^/\s@]+)@/gi, '$1:[REDACTED]@')
    // Shell env vars & CLI flags with secrets
    .replace(
      /\b((?:MYSQL_PWD|PGPASSWORD|REDISCLI_AUTH|SSHPASS|API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|NPM_TOKEN|GH_TOKEN|GITHUB_TOKEN|DB_PASSWORD|PASSWORD|PASSWD)\s*=\s*)(?:'[^']*'|"[^"]*"|\S+)/gi,
      '$1[REDACTED]',
    )
    .replace(
      /(--(?:password|passwd|pass|token|secret|api-key|auth-token)(?:=|\s+))(?:'[^']*'|"[^"]*"|\S+)/gi,
      '$1[REDACTED]',
    )
    .replace(/(\bsshpass\s+-p\s*)(?:'[^']*'|"[^"]*"|\S+)/gi, '$1[REDACTED]')
    .replace(/(\becho\s+)(?:'[^']*'|"[^"]*"|\S+)(\s*\|\s*sudo\s+-S\b)/gi, '$1[REDACTED]$2')
    .replace(/(\bcurl\b[^\n]*?(?:-u|--user)\s+[^:\s'"]+):(?:'[^']*'|"[^"]*"|\S+)/gi, '$1:[REDACTED]')
    // SQL password clauses: IDENTIFIED BY '...' / WITH PASSWORD '...'
    .replace(/(\bIDENTIFIED\s+(?:WITH\s+\S+\s+)?BY\s+)(?:'[^']*'|"[^"]*")/gi, "$1'[REDACTED]'")
    .replace(/(\b(?:WITH\s+)?(?:ENCRYPTED\s+)?PASSWORD\s+)(?:'[^']*'|"[^"]*")/gi, "$1'[REDACTED]'")
    // Redis AUTH command in JSON or CLI form
    .replace(/(\[\s*"AUTH"\s*,\s*(?:"[^"]*"\s*,\s*)?)"[^"]*"/gi, '$1"[REDACTED]"')
    .replace(/(\bredis-cli\b[^\n]*?-a\s+)(?:'[^']*'|"[^"]*"|\S+)/gi, '$1[REDACTED]');

  if (opts.extraSecrets) {
    for (const secret of opts.extraSecrets) {
      if (secret && secret.length >= 4) {
        out = out.split(secret).join('[REDACTED]');
      }
    }
  }

  return out;
}
