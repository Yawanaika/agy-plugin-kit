# Changelog

All notable changes to `agy-plugin-kit` will be documented in this file.

## [1.2.5] - 2026-12-30

### Fixed
- **`io`**: Pre-check `fs.lstatSync()` before `fs.openSync(..., 'wx')` in `withFileLock`, stale reaper locks, and `appendJsonl` rotation locks so Windows `CreateFileW(CREATE_NEW)` cannot follow dangling file symlinks instead of rejecting them.

## [1.2.4] - 2026-12-30

### Security & Bug Fixes
- **`io`**: Hardened `withFileLock` against dangling-symlink CPU hangs (`lstatSync` rejection), fixed broken mutual exclusion when `staleMs <= 0`, eliminated stale-lock reaping TOCTOU via serialized `.reap` locks with token/inode verification, guarded `appendJsonl` rotation with a `.rot.lock` to prevent multi-process `.1` clobbering, rejected non-JSON-serializable values in `appendJsonl`, stopped `ensureDir` from tightening permissions on pre-existing shared directories, fixed $O(N^2)$ carry growth & dead code in `readJsonlTail`, and replaced CPU busy-wait loops with `Atomics.wait`.
- **`vault`**: Used null-prototype output maps in `encryptFieldMap`, `decryptFieldMap`, and `EncryptedSecretMapStore.get()` to prevent `'__proto__'` field loss/prototype mutation; moved master-key loading before `try` in `FileSecretVault.decrypt()` so key errors are not masked; unified sync/async export helpers with guaranteed `finally` key zeroization; added `dispose()` support on `SecretVault` / `EncryptedSecretMapStore`.
- **`grants`**: Rejected empty/whitespace targets in `PolicyGrantStore.setGrant`/`removeGrant` and empty `resourceId` in `ResourceGrantStore.grant`; fixed `PolicyGrantStore.effectiveGrant` precedence so deeper child project rules (including `'*': 'deny'`) override shallower ancestor explicit rules; preferred newer `grantedAt` in `ResourceGrantStore.mergeLists`; added `(mtimeMs, size, ino)` caching and pre-normalized ancestor matching to eliminate repeated `readFileSync` / `realpathSync.native` calls.
- **`bridge`**: Added generation fencing (`connectGen`) so `disconnect()` during an in-flight `connect()` closes stale `App` instances instead of leaking/resurrecting them; enforced `https?://` on `browserView` in `openAuxPane`; guarded `maxContextItems` and `Array` `structuredContent`; avoided no-op `updateModelContext` RPCs in `removeContextItem`.
- **`cli`**: Fixed `--link` -> copy `install` swap by preserving symlink target paths in `assertSafeTargetDir`; blocked `$HOME` ancestors, shared plugins parent directory, and `pkgRoot` in `uninstall`; validated target before `mkdirSync`; expanded `~` in `--target`; made post-swap backup cleanup non-fatal; distinguished corrupt `package.json` in `status`.
- **`mcp`, `redact`, `audit`, `state`**: Fixed `createAppErr` field override, omitted truncated `structuredContent` by default in `createModelJsonResult`, prevented pre-handshake empty caching & added timeout backoff in `createRootsResolver`, added `~` expansion and Windows `\\?\` stripping in `normalizeProjectKey`, filtered unexpanded placeholders in `createAppHtmlReader`, fixed `curl -uuser:pass` / `sshpass` flag redaction, descending-length `extraSecrets`, and $O(N^2)$ ReDoS patterns in `redactText`, fixed `maxFieldLength: 1` surrogate splitting in `RotatingAuditLog`, and eliminated redundant reads/defaults in `state.ts`.
- **Tooling**: Isolated DOM types to `src/bridge.ts` (`tsconfig.json` `lib: ["ES2022"]`) and included `npm run release:check` in `prepublishOnly`.

## [1.2.3] - 2026-12-29

### Changed
- **Release Workflow**: Updated `.github/workflows/release.yml` to automatically extract the matching version section from `CHANGELOG.md` (with `**Full Changelog**` compare link and `--generate-notes` fallback) when creating or updating GitHub Releases.

## [1.2.2] - 2026-12-28

### Fixed
- **`mcp`**: Prevented `normalizeProjectKey` from passing Windows-style drive paths (`C:\...`) through POSIX `resolveRealpathWithAncestor` (which previously walked up to `'.'` and prefixed `process.cwd()` when evaluating historical Windows grant keys on macOS/Linux).

## [1.2.1] - 2026-12-28

### Security & Bug Fixes
- **`cli`**: Rejected empty `--target=` and flag-as-value `--target --link` arguments that previously resolved to `process.cwd()`, refused filesystem root / `$HOME` / source-overlap targets, switched atomic swaps to `renameWithWindowsRetry`, fixed `spawnNodeScript` signal forwarding, guarded `extraCommands` with `Object.hasOwn`, and made `checkVersionAlignment` handle corrupt JSON and missing lockfile versions gracefully.
- **`grants` & `state`**: Eliminated `Object.prototype` lookup/pollution bypasses (`toString`/`constructor`/`__proto__`) using `Object.create(null)` and `Object.hasOwn`, trimmed `PolicyGrantStore.effectiveGrant` targets, normalized `ResourceGrantStore` and `ProjectConfigStore` keys uniformly, and validated `AccessMode` values on load.
- **`mcp`**: Switched `normalizeProjectKey` to `realpathSync.native` with deepest-existing-ancestor canonicalization (fixing macOS casing and symlinked non-existent subpaths), defaulted `resolveModelProjectPath` to fail-closed (`trustRequestedWhenNoRoots: false`), added generation fencing and timeout retention to `createRootsResolver`, hardened `parseCliFlag`/`resolvePluginDataDir`/`truncateUtf8`/`isDirectEntrypoint`, and expanded case-insensitive `file://` URI handling.
- **`io` & `audit`**: Restricted `.corrupt.*.bak` renaming in `readJson` to `SyntaxError` (with Windows transient retry on `EBUSY`/`EPERM`), fixed multi-byte UTF-8 corruption across chunk boundaries in `readJsonlTail`, added token ownership verification, dead-PID detection, atomic stale reaping, and heartbeat refresh to `withFileLock`, made `appendJsonl` rotation atomic, backfilled `RotatingAuditLog.tail()` from `.1` after rotation, and prevented UTF-16 surrogate pair splitting.
- **`redact`**: Added coverage for password-only URLs (`redis://:pass@host`), prefixed secret env vars (`POSTGRES_PASSWORD=`, `OPENAI_API_KEY=`, `WEBDAV_PASSWORD=`), quoted/`=` `curl -u`, SQL `''`/escaped quotes, `mysql -p`, plain `AUTH`, and Windows home path variants.
- **`vault`**: Eliminated 0-byte `.master.key` creation race via temp-file hardlinking, added `FileSecretVault.dispose()`, rejected unknown export bundle KDFs and `undefined` payloads, added non-blocking `encryptExportBundleAsync`/`decryptExportBundleAsync`, and prevented `:` AAD delimiter collisions in `EncryptedSecretMapStore`.
- **`guard` & `bridge`**: Hardened `ChallengeStore` against non-finite options and returned defensive record copies; serialized `AgyAppBridge` context-pill mutations with rollback, validated JSON envelopes in `callTool`, closed failed `connect()` instances, added `disconnect()`, and applied `applyHostFonts`.

### Added & Tooling
- **`mcp` & `io` & `cli`**: Exported shared MCP helpers (`APP_MIME_TYPE`, `APP_ONLY_META`, `PluginError`, `readPackageVersion`, `createAppOk`, `createAppErr`, `createModelJsonResult`), exported `renameWithWindowsRetry`, and added headless plugin CLI support (`appHtmlRel: null`).
- **Packaging & CI**: Removed unused `@modelcontextprotocol/sdk` peer dependency, added `tsconfig.test.json` to `typecheck`, and hardened `.github/workflows/release.yml` with tag alignment verification and prerelease dist-tag routing.

## [1.2.0] - 2026-12-27

### Added
- `agy-plugin-kit/grants`: Shared project-scoped & ancestor-inheriting authorization stores — `PolicyGrantStore` (hybrid rule-map with `globalDefault`, wildcard `'*'` targets, `deny`, and restricted environment fallback such as `prod -> none`) and `ResourceGrantStore` (explicit per-resource allowlist with configurable `idField` and global `'*'` fallback).
- `agy-plugin-kit/state`: Atomic `0600` persistence helpers — `JsonStateStore` (with `defaults`, `sanitize`, `merge`, `beforeSave`, `patch`, `update`) and `ProjectConfigStore` (normalized per-project config maps).
- `agy-plugin-kit/vault`: Added `EncryptedSecretMapStore` (file-backed AES-256-GCM per-record secret map with transparent legacy plaintext read & automatic upgrade on write) plus `encryptFieldMap` / `decryptFieldMap` helpers.
- `agy-plugin-kit/guard`: Added `ChallengeStore.consumeWithMeta()` returning typed metadata without parallel map drift/expiry leaks, plus opt-in `matchEmptyScope` for unscoped challenge compatibility.
- `agy-plugin-kit/mcp`: Added `resolvePluginDataDir()` (3-tier explicit / env / `~/.gemini/antigravity/plugin_data/<name>` resolution) and `resolveDefaultPluginsDir()`.
- `agy-plugin-kit/cli`: Added `checkVersionAlignment()` and `assertVersionAlignment()` for CI/release validation of `package.json`, `plugin.json`, `package-lock.json`, and release tags.
- `agy-plugin-kit/bridge`: Expanded `BridgeRpcResult` with standard optional `needConfirmation` and `details` fields so plugins can instantiate `AgyAppBridge` directly without boilerplate wrappers.

## [1.1.1] - 2026-12-26

### Fixed
- **CI / Packaging**: Regenerated clean `package-lock.json` compatible with both npm 10 (Node 22) and npm 11, fixing `npm ci` `Invalid Version` failures.
- **Release Workflow**: Made GitHub Release creation and npm publish steps idempotent across reruns.
- **Tests**: Switched `createRootsResolver` test URI to `pathToFileURL` for cross-platform Windows compatibility.

## [1.0.0] - 2026-12-26

### Added
- `agy-plugin-kit/io`: Atomic JSON read/write with corrupt backup, `0700`/`0600` permissions, size-rotating JSONL append, reverse chunked JSONL tail reader with predicate filtering, and cross-process `O_EXCL` file lock (`withFileLock`).
- `agy-plugin-kit/vault`: AES-256-GCM + AAD credential vault (`FileSecretVault`) with race-free `wx` master key creation, plus strengthened `scrypt-v2` encrypted export/import bundles.
- `agy-plugin-kit/redact`: Secret redaction for GitHub/npm/AWS/API tokens, HTTP Authorization headers, embedded URL credentials, SQL/shell passwords, PEM keys, and home paths.
- `agy-plugin-kit/audit`: Redacted, size-rotating `RotatingAuditLog` with reverse chunked filtered reads.
- `agy-plugin-kit/guard`: One-time SHA-256 scope-bound `ChallengeStore` with `timingSafeEqual` verification and bounded capacity.
- `agy-plugin-kit/mcp`: CLI flag parser, `realpath`-aware `normalizeProjectKey`, `matchDeepestAncestorKey`, TTL-cached `createRootsResolver`, `resolveModelProjectPath`, mtime-cached `createAppHtmlReader`, UTF-8 safe `truncateUtf8`, and `setupGracefulShutdown`.
- `agy-plugin-kit/cli`: Cross-platform atomic plugin CLI (`install`/`uninstall`/`status`/`serve`) with Windows Node 22+ `shell: true` fix, staging swap with rollback, and lockfile preservation.
- `agy-plugin-kit/bridge`: Browser-only SEP-1865 MCP App bridge (`AgyAppBridge`) with retryable connect, accumulating multi-pill `updateModelContext` + Antigravity UI metadata, `sendChatMessage`, `openExternalUrl`, and `openAuxPane`.
- Licensed under **MIT + No Capture License (MITNC-1.1)** (`SEE LICENSE IN LICENSE`).
