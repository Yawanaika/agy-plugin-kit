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

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/y;
const PEM_END_RE = /-----END [A-Z0-9 ]*PRIVATE KEY-----/y;

function redactPemBlocks(input: string): string {
  const firstBegin = input.indexOf('-----BEGIN ');
  if (firstBegin === -1 || !input.includes('-----END ')) return input;

  let out = '';
  let pos = 0;
  let searchPos = firstBegin;

  while (searchPos !== -1) {
    PEM_BEGIN_RE.lastIndex = searchPos;
    const beginMatch = PEM_BEGIN_RE.exec(input);
    if (!beginMatch) {
      searchPos = input.indexOf('-----BEGIN ', searchPos + 11);
      continue;
    }

    const afterBegin = beginMatch.index + beginMatch[0].length;
    let endSearch = input.indexOf('-----END ', afterBegin);
    let endFinish = -1;
    while (endSearch !== -1) {
      PEM_END_RE.lastIndex = endSearch;
      const endMatch = PEM_END_RE.exec(input);
      if (endMatch) {
        endFinish = endMatch.index + endMatch[0].length;
        break;
      }
      endSearch = input.indexOf('-----END ', endSearch + 9);
    }

    if (endFinish === -1) {
      // No closing END marker exists anywhere after this BEGIN
      break;
    }

    out += input.slice(pos, beginMatch.index) + '[REDACTED_PRIVATE_KEY]';
    pos = endFinish;
    searchPos = input.indexOf('-----BEGIN ', pos);
  }

  return pos === 0 ? input : out + input.slice(pos);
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
        const variants = new Set<string>([home]);
        if (home.includes('\\')) {
          variants.add(home.replace(/\\/g, '/'));
          variants.add(home.replace(/\\/g, '\\\\'));
        }
        for (const variant of variants) {
          if (process.platform === 'win32') {
            out = out.replace(new RegExp(escapeRegExp(variant), 'gi'), '~');
          } else {
            out = out.split(variant).join('~');
          }
        }
      }
    } catch {
      // ignore if homedir unavailable
    }
  }

  // PEM private key blocks (linear-time scan immune to unclosed-header ReDoS)
  out = redactPemBlocks(out);

  out = out
    // GitHub / npm / AWS / AI provider tokens
    .replace(/\b(ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|gh[ousr]_[A-Za-z0-9_]{20,})\b/g, '[REDACTED_GH_TOKEN]')
    .replace(/\b(npm_[A-Za-z0-9]{20,})\b/g, '[REDACTED_NPM_TOKEN]')
    .replace(/\b(AKIA[0-9A-Z]{16})\b/g, '[REDACTED_AWS_KEY]')
    .replace(/\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})\b/g, '[REDACTED_API_KEY]')
    // HTTP Authorization headers (Bearer / Basic)
    .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi, '$1[REDACTED]')
    .replace(/\b(Basic\s+)[A-Za-z0-9+/=]{6,}/gi, '$1[REDACTED]')
    // URL embedded credentials: scheme://[user]:pass@host (also handles password-only URLs like redis://:pass@host)
    .replace(/([a-z][a-z0-9+.-]*:\/\/[^/\s:@]*):([^/\s@]+)@/gi, '$1:[REDACTED]@')
    // Shell env vars (including prefixed names like POSTGRES_PASSWORD=, OPENAI_API_KEY=, WEBDAV_PASSWORD=)
    .replace(
      /\b([A-Z0-9_]*(?:MYSQL_PWD|PGPASSWORD|REDISCLI_AUTH|SSHPASS|API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|NPM_TOKEN|GH_TOKEN|GITHUB_TOKEN|DB_PASSWORD|CLIENT_SECRET|PASSWORD|PASSWD)\s*=\s*)(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+)/gi,
      '$1[REDACTED]',
    )
    .replace(
      /(--(?:password|passwd|pass|token|secret|api-key|auth-token)(?:=|\s+))(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+)/gi,
      '$1[REDACTED]',
    )
    // sshpass with optional intermediate flags (e.g. sshpass -v -p pass, sshpass -vp pass, sshpass -P "Prompt:" -p pass)
    .replace(
      /(\b[sS][sS][hH][pP][aA][sS][sS]\b(?:\s+(?:-[dfP](?:\s+(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+)|\S+)|-[a-ceg-oq-zA-CEG-OQ-Z]+|--[a-zA-Z-]+(?:=(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+))?))*\s+-[a-ceg-oq-zA-CEG-OQ-Z]*p\s*)(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+)/g,
      '$1[REDACTED]',
    )
    .replace(/(\becho\s+)(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+)(\s*\|\s*sudo\s+-S\b)/gi, '$1[REDACTED]$2')
    // curl credentials (scoped per line segment to prevent O(N^2) backtracking; supports -uuser:pass, -u user:pass, --user=user:pass)
    .replace(/\bcurl\b[^\n]*/gi, (segment) =>
      segment.replace(
        /((?:^|\s)(?:--user(?:=|\s+)|-u(?:=|\s+)?))(?:'([^':\n]*):(?:''|[^'])*'|"([^":\n]*):(?:\\.|[^"\\])*"|([^:\s'"]*):(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+))/gi,
        (_m, prefix: string, uSingle: string | undefined, uDouble: string | undefined, uBare: string | undefined) => {
          if (uSingle !== undefined) return `${prefix}'${uSingle}:[REDACTED]'`;
          if (uDouble !== undefined) return `${prefix}"${uDouble}:[REDACTED]"`;
          return `${prefix}${uBare ?? ''}:[REDACTED]`;
        },
      ),
    )
    // MySQL CLI inline password flag: mysql -u root -pSecret (scoped per line segment to prevent O(N^2) ReDoS)
    .replace(/\bmysql(?:dump)?\b[^\n]*/gi, (segment) =>
      segment.replace(/(\s-p)(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+)/gi, '$1[REDACTED]'),
    )
    // SQL password clauses: IDENTIFIED BY '...' / WITH PASSWORD '...'
    .replace(/(\bIDENTIFIED\s+(?:WITH\s+\S+\s+)?BY\s+)(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*")/gi, "$1'[REDACTED]'")
    .replace(/(\b(?:WITH\s+)?(?:ENCRYPTED\s+)?PASSWORD\s+)(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*")/gi, "$1'[REDACTED]'")
    // Redis AUTH command in JSON, CLI (-a), or plain text form
    .replace(/(\[\s*"AUTH"\s*,\s*(?:"(?:\\.|[^"\\])*"\s*,\s*)?)"(?:\\.|[^"\\])*"/gi, '$1"[REDACTED]"')
    .replace(/\bredis-cli\b[^\n]*/gi, (segment) =>
      segment.replace(/(\s-a\s+)(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+)/gi, '$1[REDACTED]'),
    )
    .replace(/(^\s*AUTH\s+(?:(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+)\s+)?)(?:'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|\S+)/gim, '$1[REDACTED]');

  if (opts.extraSecrets && opts.extraSecrets.length > 0) {
    // Sort longest secrets first so shorter substrings cannot partially redact longer secrets and leave tails exposed
    const sortedSecrets = [...new Set(opts.extraSecrets)]
      .filter((s): s is string => typeof s === 'string' && s.length >= 4)
      .sort((a, b) => b.length - a.length);
    for (const secret of sortedSecrets) {
      out = out.split(secret).join('[REDACTED]');
    }
  }

  return out;
}
