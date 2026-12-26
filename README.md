<p align="center">
  <img src="./assets/banner.svg" alt="AI Token Saver MCP (ai-token-saver-mcp) by Aone Pixel — Always-Low-Token & Time-Saving Local MCP Server" width="100%" />
</p>

<p align="center">
  <strong>A local safety and context helper for AI coding — zero dependencies, Python 3.9+.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9%2B-22c55e?style=flat-square" alt="Python 3.9+" />
  <img src="https://img.shields.io/badge/Dependencies-Zero-4ade80?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/MCP-Ready-22c55e?style=flat-square" alt="MCP Ready" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local-16a34a?style=flat-square" alt="100% Local" />
  <img src="https://img.shields.io/badge/License-MIT-zinc?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  Built by <a href="https://aonepixel.com"><strong>Aone Pixel</strong></a> • Works with <strong>any MCP-compatible AI app</strong>, CLI workflow, and repository.
</p>

---

## Why `ai-token-saver-mcp`?

Most AI coding tools blindly read entire repositories, giant JSON files, and repeat the same unchanged files — draining your daily quota, money, and time.

**AI Token Saver MCP (`ai-token-saver-mcp`) sits locally between your AI app and your repo** as a zero-token pre-flight gateway:

- **Hard Token Firewall (`safe_read`):** Blocks huge files from blowing up your context window and returns a compact signature digest instead.
- **Pre-Commit Secret Check (`check-secrets`):** Blocks staged `.env`/key files and common hardcoded secret patterns before they reach GitHub.
- **Repeat-Read Deduplication:** Skips unchanged files read earlier in the same MCP session (never caches blocked/sensitive files).
- **Local Exact-Match Cache:** Returns answers for repeated identical questions in **&lt;1ms** with zero API calls.
- **Pluggable Industry Audit Packs (0 tokens):** Built-in `general`, `adsense`, and `ecommerce` checklists with `--strict` CI mode.
- **Smart Model Router (`route`) *(Experimental)*:** Heuristic tier suggestion (`CACHE` → `LOCAL` → `FAST` → `BALANCED` → `DEEP`). Cannot see your AI app's real routing.
- **Daily Quota Alerts (`quota`) *(Experimental)*:** Tracks only calls routed through this tool — it cannot see your AI app's actual billing or usage.
- **Natural Language First:** Your AI app keeps replying in *your* language — zero manual language config needed.

<p align="center">
  <img src="./assets/architecture.svg" alt="AI Token Saver MCP Architecture — Any AI App to Local MCP Gateway to Any Repo" width="100%" />
</p>

---

## Real Benchmarks (Production Next.js Repo)

<p align="center">
  <img src="./assets/savings-chart.svg" alt="AI Token Saver MCP Real Token Savings Benchmark Chart" width="100%" />
</p>

| Scenario | Without MCP | With `ai-token-saver-mcp` | Saved |
| --- | --- | --- | --- |
| Read `3.9MB` JSON data file | `~1,019,201 tok` | `~207 tok` (Firewall) | **99.98%** |
| Read `145KB` React component | `~37,098 tok` | `~438 tok` (Digest) | **98.8%** |
| Repeat unchanged file read | `~37,098 tok` | `~18 tok` (Dedup hit) | **99.95%** |
| Repeat question | Full API call | `0 tok` (Local cache) | **100%** |
| SEO / AdSense / E-commerce audit | AI repo scan | `0 tok` (Local pack) | **100%** |

---

## 60-Second Plug & Play Setup

Requires **Python 3.9+** (zero `pip` dependencies). If you don't have Python installed:

```bash
# macOS
brew install python

# Windows (PowerShell) — use `python` instead of `python3` if needed
winget install -e --id Python.Python.3.12

# Linux (Ubuntu/Debian)
sudo apt update && sudo apt install -y python3
```

### Choose 1 Install Method

#### Option A — Clone the Repo (Recommended for MCP + CLI)

```bash
git clone https://github.com/aonepixel/ai-token-saver-mcp.git
cd ai-token-saver-mcp
python3 ai_token_saver.py setup --daily-limit 100000
```

> **One-command config write:** `python3 ai_token_saver.py setup --client cursor --write` (also supports `claude` and `vscode`). Existing MCP servers in the config file are preserved.  
> On Windows, replace `python3` with `python`.

Paste that JSON into your MCP-compatible AI app's config (e.g., Claude Desktop, Cursor, VS Code, Windsurf, etc.):

```json
{
  "mcpServers": {
    "ai-token-saver-mcp": {
      "command": "python3",
      "args": ["/ABSOLUTE/PATH/TO/ai_token_saver_mcp.py", "--root", "/PATH/TO/YOUR/REPO"]
    }
  }
}
```

Restart your AI app. **Done.**

#### Option B — 1-Line Install (`pipx` / `uvx`, No Clone)

```bash
pipx install git+https://github.com/aonepixel/ai-token-saver-mcp.git
# Then run anywhere as:
ai-token-saver setup --daily-limit 100000

# Or run once without installing:
uvx --from git+https://github.com/aonepixel/ai-token-saver-mcp.git ai-token-saver map
```

#### Option C — Zero Local Setup (GitHub Action)

No Python allowed on your machine? Jump to the [GitHub Action](#github-action-zero-local-setup) below.

---

## Copy-Paste CLI Cheatsheet

> If you installed with `pipx`, replace `python3 ai_token_saver.py` with `ai-token-saver`.

```bash
# Smart Model Router + Local Cache (0 tokens)
python3 ai_token_saver.py route "Fix button color"                  # -> FAST model
python3 ai_token_saver.py route "Design auth architecture" --json   # -> DEEP (auto-switch API)
python3 ai_token_saver.py cache add "Where is og image?" "public/og-image.png"
python3 ai_token_saver.py cache get "og image location?"            # -> MISS (only the same question hits)

# Token Firewall, Digest & Budget
python3 ai_token_saver.py read src/components/App.tsx               # Auto-digests if > 1,500 tok
python3 ai_token_saver.py read src/components/App.tsx --start 1 --end 80
python3 ai_token_saver.py digest src/                               # Signatures only (~80% smaller)
python3 ai_token_saver.py budget --top 10                           # Spot token-heavy files

# Repo Map, Token-Safe Search & Compact Diff
python3 ai_token_saver.py map --depth 3 --copy                      # Copy compact map to clipboard
python3 ai_token_saver.py search "checkout" src/                    # Skips huge/noisy files
python3 ai_token_saver.py diff --max-tokens 2000 --copy             # Compact git diff for PR review

# Pre-commit secret check (blocks staged .env, keys & common hardcoded secrets)
python3 ai_token_saver.py check-secrets --staged
python3 ai_token_saver.py check-secrets --install-hook              # Auto-run before every git commit

# Zero-Token Industry Audit Packs (USA & India Ready)
python3 ai_token_saver.py audit --pack general                      # Hygiene + secrets + alt + SEO
python3 ai_token_saver.py audit --pack adsense                      # ads.txt, privacy, sitemap, OG
python3 ai_token_saver.py audit --pack ecommerce                    # Product JSON-LD, SKU, policies
python3 ai_token_saver.py audit --pack ecommerce --strict           # Exit 1 if check missing or secret found

# Daily Token Quota & Save-Work Alerts (USD $ + INR ₹)
python3 ai_token_saver.py quota status                              # Used / left + alert status
python3 ai_token_saver.py quota set 250000                          # Set custom daily limit

# Web Search, Image, PDF & Video Token Savers
python3 ai_token_saver.py distill page.html --max-tokens 600        # Strip HTML noise (80-95% saved)
python3 ai_token_saver.py media brochure.pdf                        # Page count + text-first preview
python3 ai_token_saver.py media screenshot.png                      # Low-res vision token estimate
python3 ai_token_saver.py media demo.mp4                            # Transcript-first / low-FPS guide
```

---

## Daily Token Alert Thresholds

| Usage | Indicator | Action |
| --- | --- | --- |
| `0% – 49%` | 🟢 Green | Normal — shows used, left & saved (`$ / ₹`) |
| `50% – 79%` | 🟡 Yellow | Warning — prefer `FAST` model or local cache |
| `80% – 99%` | 🔴 Red | Alert — **SAVE YOUR WORK — approaching daily limit!** |
| `100%+` | 🚨 Red Critical | Limit reached — **SAVE YOUR WORK NOW!** |

---

## MCP Tools Included

| Tool | What it does |
| --- | --- |
| `repo_map` | Ultra-compact repository structure map |
| `safe_read` | Token Firewall + **repeat-read deduplication** |
| `repo_digest` | Imports, classes & function signatures only |
| `repo_search` | Token-safe regex search (skips huge/noisy files) |
| `repo_budget` | Lists largest token-heavy files |
| `repo_audit` | `general` / `adsense` / `ecommerce` audits (0 tokens) |
| `repo_diff` | Compact git diff capped by token budget |
| `route_query` | Cache check + `LOCAL`/`FAST`/`BALANCED`/`DEEP` router |
| `cache_answer` | Stores verified Q&A locally for 0-token reuse |
| `daily_quota` | Daily token usage, remaining & save-work warnings |
| `distill_text` | Compresses HTML/web-search results by 80–95% |
| `media_brief` | Low-token strategy & preview for images, PDFs & videos |
| `session_roi` | Cumulative tokens, dedup hits, USD & time saved |

---

## GitHub Action (Zero Local Setup)

Add `.github/workflows/ai-token-saver.yml` to any repository:

```yaml
name: AI Token Saver Audit
on: [pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aonepixel/ai-token-saver-mcp@v1.0.0   # pin to a release tag instead of @main
        with:
          pack: ecommerce   # general | adsense | ecommerce
          root: .           # optional: path to audit
          strict: "true"    # optional: fail job if check missing or secret found (available on next release tag after v1.0.0)
```

---

## Testing, Security & Changelog

```bash
python3 -m unittest discover -s tests -v
```

- [SECURITY.md](./SECURITY.md) — what masking blocks and what regex checks can miss.
- [CHANGELOG.md](./CHANGELOG.md) — release and unreleased changes.

---

## GitHub Topics (for Discovery & SEO)
`token-saver` • `time-saver` • `low-token` • `always-low-token` • `ai-token-saver` • `mcp` • `mcp-server` • `llm-cost-optimization` • `finops` • `ai-coding` • `zero-dependency` • `python` • `aone-pixel`

---

## License & Brand

MIT License — Copyright (c) 2026 **[Aone Pixel](https://aonepixel.com)** (`hello@aonepixel.com`).  
Free for personal, startup, agency, open-source, and commercial use worldwide.
