# Changelog

All notable changes to `agy-plugin-kit` will be documented in this file.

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
