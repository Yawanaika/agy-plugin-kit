# agy-plugin-kit

[![CI](https://github.com/Yawanaika/agy-plugin-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/Yawanaika/agy-plugin-kit/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/agy-plugin-kit.svg)](https://www.npmjs.com/package/agy-plugin-kit)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](./LICENSE)

Shared zero-dependency core toolkit for Google Antigravity (AGY) plugins and MCP Apps (`agy-dbtool`, `agy-market`, `agy-sshtool`, and future AGY plugins).

## Subpath Exports

| Subpath | Runtime | Purpose |
| :--- | :--- | :--- |
| `agy-plugin-kit/io` | Node | Atomic JSON writes (random tmp + cleanup), corrupt-safe reads (`.corrupt.bak`), `0700`/`0600` permissions, size-rotating JSONL append, reverse chunked JSONL tail reader, file mutex lock |
| `agy-plugin-kit/vault` | Node | AES-256-GCM + AAD credential vault (`FileSecretVault`, race-free `wx` key creation) and scrypt encrypted export/import bundles |
| `agy-plugin-kit/redact` | Node / Pure | Secret & credential redaction for tokens, URLs, SQL/shell passwords, PEM blocks, and home paths |
| `agy-plugin-kit/audit` | Node | Rotating, redacted `0600` JSONL audit log with reverse chunked filtered reads |
| `agy-plugin-kit/guard` | Node | One-time SHA-256 scope-bound `ChallengeStore` with `timingSafeEqual`, metadata return (`consumeWithMeta`), and bounded capacity |
| `agy-plugin-kit/grants` | Node | Project-scoped & ancestor-inheriting authorization stores: `PolicyGrantStore` (hybrid rule-map + restricted env fallback) and `ResourceGrantStore` (per-resource allowlist) |
| `agy-plugin-kit/state` | Node | Atomic `0600` JSON stores: `JsonStateStore` (MCP App UI state / preferences) and `ProjectConfigStore` (per-project config maps) |
| `agy-plugin-kit/mcp` | Node | CLI flag parser, `resolvePluginDataDir` / `resolveDefaultPluginsDir`, `realpath`-aware project path normalization, deepest-ancestor grant matcher, TTL-cached MCP roots resolver, mtime-cached HTML reader, UTF-8 safe byte truncation, graceful stdio/signal shutdown |
| `agy-plugin-kit/cli` | Node | Cross-platform atomic plugin installer (`install` / `uninstall` / `status` / `serve`), Windows Node 22+ `shell: true` fix, staging swap with rollback, lockfile preservation, and `checkVersionAlignment` / `assertVersionAlignment` |
| `agy-plugin-kit/bridge` | Browser | SEP-1865 MCP App bridge (`AgyAppBridge`) with retryable connect, multi-pill `updateModelContext` + AGY pill metadata, `sendChatMessage`, `openExternalUrl`, and `toggle-aux-pane` |

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```
