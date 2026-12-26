<p align="center">
  <img src="./assets/banner.svg" alt="AI Token Saver MCP by Aone Pixel — A Local Safety and Context Helper for AI Coding" width="100%" />
</p>

<p align="center">
  <strong>A local safety and context helper for AI coding — zero dependencies, Python 3.9+.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9%2B-22c55e?style=flat-square" alt="Python 3.9+" />
  <img src="https://img.shields.io/badge/Dependencies-Zero-4ade80?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/MCP-Ready-22c55e?style=flat-square" alt="MCP Ready" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local-16a34a?style=flat-square" alt="100% Local" />
  <img src="https://img.shields.io/badge/License-MIT-334155?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <a href="#quick-start-in-3-steps">Quick Start</a> ·
  <a href="#connect-your-ai-app">Claude / Antigravity / Cursor / VS Code</a> ·
  <a href="#cli-cheat-sheet">CLI Cheat Sheet</a> ·
  <a href="#github-action-ci-audit">GitHub Action</a> ·
  <a href="./SECURITY.md">Security</a>
</p>

---

## Why Use AI Token Saver MCP?

AI coding assistants often read oversized JSON files, lockfiles, and unchanged files repeatedly — burning context and risking accidental secret leaks. **AI Token Saver MCP** runs entirely on your machine between your AI app and your repository.

| Feature | What It Does |
| --- | --- |
| **Secret Guard (`check-secrets`)** | Blocks staged `.env` files, private keys, and common hardcoded secrets before they reach GitHub or an AI model. |
| **Token Firewall (`safe_read`)** | Blocks oversized files from filling your context window and returns a compact signature digest instead. |
| **Repeat-Read Deduplication** | Skips unchanged files already read in the same MCP session. Blocked and sensitive files are never cached. |
| **Exact-Match Cache (`cache`)** | Returns saved answers for identical repeated questions locally with zero API calls. |
| **Zero-Token Audits (`audit`)** | Built-in `general`, `adsense`, and `ecommerce` checklists with a `--strict` mode for CI. |
| **Model Router (`route`)** *(Experimental)* | Suggests a model tier (`CACHE`, `LOCAL`, `FAST`, `BALANCED`, or `DEEP`). It cannot see your AI app's real routing. |
| **Daily Quota (`quota`)** *(Experimental)* | Tracks only calls made through this tool. It cannot see your AI app's real billing or usage. |

<p align="center">
  <img src="./assets/architecture.svg" alt="AI Token Saver MCP Architecture — AI Apps to Local MCP Gateway to Your Repository" width="100%" />
</p>

---

## Quick Start in 3 Steps

### Step 1: Install Python 3.9 or Newer

| Operating System | Install Command | Python Command |
| --- | --- | --- |
| **macOS** | `brew install python` | `python3` |
| **Windows (PowerShell)** | `winget install -e --id Python.Python.3.12` | `python` |
| **Linux (Ubuntu / Debian)** | `sudo apt update && sudo apt install -y python3` | `python3` |

Verify your installation:

```bash
python3 --version   # Windows: python --version
```

### Step 2: Get the Tool (Choose One)

| Option | Command | Best For |
| --- | --- | --- |
| **A. Clone the repository** *(recommended)* | `git clone https://github.com/aonepixel/ai-token-saver-mcp.git && cd ai-token-saver-mcp` | MCP server and CLI on any OS |
| **B. Install with `pipx`** *(no clone)* | `pipx install git+https://github.com/aonepixel/ai-token-saver-mcp.git` | Global `ai-token-saver` command |
| **C. GitHub Action** *(no local install)* | See [GitHub Action (CI Audit)](#github-action-ci-audit) | Running audits in CI only |

> **Tip:** If you installed with `pipx`, replace `python3 ai_token_saver.py` with `ai-token-saver`.  
> **Windows users:** Replace `python3` with `python` in the commands below.

### Step 3: Generate Your Config

Run this command from the cloned `ai-token-saver-mcp` folder:

```bash
python3 ai_token_saver.py setup --root /PATH/TO/YOUR/PROJECT
```

It prints a ready-to-paste JSON snippet with your exact local file paths.

---

## Connect Your AI App

### 1. Claude Desktop (One Command)

```bash
python3 ai_token_saver.py setup --root /PATH/TO/YOUR/PROJECT --client claude --write
```

This safely merges the entry into Claude Desktop's config without removing your existing MCP servers:

| Operating System | Config File Path |
| --- | --- |
| **macOS** | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| **Windows** | `%APPDATA%\Claude\claude_desktop_config.json` |
| **Linux** | `~/.config/Claude/claude_desktop_config.json` |

Restart Claude Desktop when finished.

### 2. Antigravity

1. Run `python3 ai_token_saver.py setup --root /PATH/TO/YOUR/PROJECT` and copy the printed JSON block.
2. Open **Antigravity → MCP Servers → Manage MCP → View Raw Config (`mcp_config.json`)**.
3. Paste the `ai-token-saver-mcp` entry inside `"mcpServers"` and save the file.
4. Refresh or restart MCP servers in Antigravity.

```json
{
  "mcpServers": {
    "ai-token-saver-mcp": {
      "command": "python3",
      "args": ["/ABSOLUTE/PATH/TO/ai_token_saver_mcp.py", "--root", "/PATH/TO/YOUR/PROJECT"]
    }
  }
}
```

> **Windows users:** Set `"command"` to `"python"` and escape backslashes in paths (for example, `C:\\Users\\you\\ai-token-saver-mcp\\ai_token_saver_mcp.py`).

### 3. Cursor (One Command)

```bash
python3 ai_token_saver.py setup --root /PATH/TO/YOUR/PROJECT --client cursor --write
```

This writes or updates `<PROJECT>/.cursor/mcp.json`. Restart Cursor or reload MCP.

### 4. VS Code (One Command)

```bash
python3 ai_token_saver.py setup --root /PATH/TO/YOUR/PROJECT --client vscode --write
```

This writes or updates `<PROJECT>/.vscode/mcp.json` using the `"servers"` key. Reload VS Code.

### 5. Any Other MCP-Compatible App

Run `python3 ai_token_saver.py setup --root /PATH/TO/YOUR/PROJECT` and paste the printed JSON into your app's MCP configuration file (Windsurf, Cline, Zed, Continue, and others).

---

## Sample Context Size Comparison

<p align="center">
  <img src="./assets/savings-chart.svg" alt="Sample Context Size Comparison — Raw File Reads vs. AI Token Saver MCP" width="100%" />
</p>

---

## CLI Cheat Sheet

```bash
# Pre-commit secret check (recommended for every repository)
python3 ai_token_saver.py check-secrets --staged                  # Scan staged files (exit 1 on leak)
python3 ai_token_saver.py check-secrets --install-hook            # Run automatically before git commit

# Safe file reading, digests, and search
python3 ai_token_saver.py read src/components/App.tsx             # Auto-digest files over 1,500 tokens
python3 ai_token_saver.py read src/components/App.tsx --start 1 --end 80
python3 ai_token_saver.py digest src/                             # Imports, classes, and functions only
python3 ai_token_saver.py search "checkout" src/                  # Skip large and sensitive files
python3 ai_token_saver.py map --depth 3 --copy                    # Copy compact repository map
python3 ai_token_saver.py budget --top 10                         # List largest token-heavy files
python3 ai_token_saver.py diff --max-tokens 2000 --copy           # Copy compact, redacted git diff

# Zero-token audits (--strict exits 1 if a check is missing or a secret is found)
python3 ai_token_saver.py audit --pack general
python3 ai_token_saver.py audit --pack adsense
python3 ai_token_saver.py audit --pack ecommerce --strict

# Exact-match cache (0 API calls)
python3 ai_token_saver.py cache add "Where is og image?" "public/og-image.png"
python3 ai_token_saver.py cache get "where is og image"           # Exact HIT
python3 ai_token_saver.py cache get "og image location?"          # MISS (exact question only)

# Experimental (cannot see your AI app's real usage or routing)
python3 ai_token_saver.py route "Fix button color"
python3 ai_token_saver.py quota status

# Web and media helpers
python3 ai_token_saver.py distill page.html --max-tokens 600      # Strip HTML noise
python3 ai_token_saver.py media brochure.pdf                      # Page count and text-first preview
python3 ai_token_saver.py media screenshot.png                    # Low-resolution token estimate
python3 ai_token_saver.py media demo.mp4                          # Transcript-first / low-FPS guide
```

---

## MCP Tools Included

| Tool | Purpose |
| --- | --- |
| `safe_read` | Token Firewall, secret blocking, and repeat-read deduplication |
| `repo_map` | Compact repository structure map |
| `repo_digest` | Imports, classes, and function signatures only |
| `repo_search` | Token-safe, redacted regex search |
| `repo_budget` | Lists largest token-heavy files |
| `repo_audit` | `general`, `adsense`, and `ecommerce` audits (0 tokens) |
| `repo_diff` | Compact, redacted git diff capped by token budget |
| `route_query` | Exact cache check and heuristic tier suggestion *(Experimental)* |
| `cache_answer` | Stores verified Q&A locally for exact-match reuse |
| `daily_quota` | Local usage counter and warnings *(Experimental)* |
| `distill_text` | Compresses HTML and web text |
| `media_brief` | Low-token strategy and preview for images, PDFs, and videos |
| `session_roi` | Cumulative tokens, dedup hits, and compute time in this session |

---

## Project Config (`.ai-token-saver.json`)

Add an optional `.ai-token-saver.json` file to your repository root to customize ignored folders, extra secret patterns, and which checks `audit --strict` enforces:

```json
{
  "ignore": ["generated", "vendor_cache"],
  "extra_secret_patterns": [
    { "label": "Internal Token", "pattern": "\\bINT_[A-Z0-9]{16}\\b" }
  ],
  "required_checks": ["robots.txt / robots.ts", "Privacy policy page"]
}
```

When a check is missing, `audit` prints an exact 1-line `-> Fix:` suggestion (and includes `"fixes"` in `--json` output).

---

## GitHub Action (CI Audit)

Add `.github/workflows/ai-token-saver.yml` to any repository:

```yaml
name: AI Token Saver Audit
on: [pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aonepixel/ai-token-saver-mcp@v1.1.0
        with:
          pack: ecommerce   # general | adsense | ecommerce
          root: .           # Optional: path to audit
          strict: "true"    # Optional: fail job if a check is missing or a secret is found
```

---

## Testing, Security & Changelog

```bash
python3 -m unittest discover -s tests -v
```

- [SECURITY.md](./SECURITY.md) — what masking blocks and what regex checks can miss.
- [CHANGELOG.md](./CHANGELOG.md) — release history and notes.

---

## Topics

`ai-token-saver` · `mcp` · `mcp-server` · `ai-coding` · `secret-scanning` · `pre-commit` · `token-saver` · `llm-cost-optimization` · `zero-dependency` · `python` · `aone-pixel`

---

## License

MIT License — Copyright (c) 2026 **[Aone Pixel](https://aonepixel.com)** (`hello@aonepixel.com`).
