# Security Policy

AI Token Saver MCP runs locally using Python's standard library (zero external dependencies) and does not send your code anywhere by itself.

## What Is Protected
- Blocks reading common credential files (`.env`, `.env.*` except `.env.example`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`, etc.).
- Blocks path traversal and symlinks resolving outside the repository root.
- Masks common secret formats before returning output to an AI model (cloud access keys, payment secret keys, provider/API keys, VCS tokens, private key headers, basic credential assignments, and `user:pass@host` URLs).
- Provides `check-secrets --staged` (and `--install-hook`) to help catch staged keys before they reach GitHub.

## What Regex Masking Can Miss
Do not treat this tool as a complete secret scanner or security boundary. Pattern matching can miss:
- Custom or proprietary API tokens with unrecognized prefixes.
- Base64-encoded, split, concatenated, or obfuscated secrets.
- Secrets embedded in binary files, images, PDFs, or files larger than the scan limit.
- Multi-line credentials or non-standard config formats.
- Unrecognized credential variable names (for example, `auth_val` or `my_key`).

If a secret is accidentally committed or sent to a third-party model, **rotate/revoke it immediately**.

## Reporting a Vulnerability
Please report security issues privately by emailing `hello@aonepixel.com` with steps to reproduce. Do not open a public issue containing real credentials.
