# Changelog

All notable changes to `ai-token-saver-mcp` are documented here.

## Unreleased
### Added
- Optional `.ai-token-saver.json` project config (`ignore`, `extra_secret_patterns`, `required_checks`).
- Exact `-> Fix:` suggestions on missing `audit` checks (and `"fixes"` field in `--json` output).
- Improved `digest` signature extraction for indented Python/TS class methods and JS/TS arrow functions.

## v1.1.0 — 2026-12-26
### Security
- Blocked sensitive files and symlinks escaping the repository root in `walk_repo`, `digest`, `search`, `diff`, `distill`, and MCP `safe_read` deduplication.
- Added redaction for payment secret keys, credential-like assignments, and URL credentials (`user:pass@host`) across `digest`, `search`, `diff`, `cache`, and `distill`.
- Hardened `action.yml` to pass inputs via environment variables (`env:`) instead of direct shell interpolation.
- Added `check-secrets --staged` and `--install-hook` pre-commit secret check.

### Changed
- Raised minimum Python version to **3.9+** (`Path.is_relative_to`).
- Switched local cache to **exact-match only** (removed fuzzy similarity matching to prevent stale/wrong hits).
- Updated `audit` to match real page/file names instead of substring matches (`returnHelper.ts` no longer counts as a refund page).
- Added `audit --strict` (exit code `1` when a check is missing or a secret pattern is found).
- Added `setup --client <claude|cursor|vscode> --write` to safely merge MCP config without overwriting existing servers.
- Clarified README install options, honest scope (experimental labels on `route`/`quota`), and pinned GitHub Action example to `@v1.0.0`.
- Added unit tests (`tests/`) and PR CI workflow (`.github/workflows/tests.yml`), plus `SECURITY.md` and `CHANGELOG.md`.

## v1.0.0 — 2026-12-26
- Initial release of AI Token Saver MCP CLI, MCP stdio server, and GitHub Action.
