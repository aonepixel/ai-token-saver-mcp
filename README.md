<p align="center">
  <img src="./assets/banner.svg" alt="AI Token Saver MCP (ai-token-saver-mcp) by Aone Pixel — Always-Low-Token & Time-Saving Local MCP Server" width="100%" />
</p>

<p align="center">
  <strong>Always-low-token, time-saving AI coding MCP server — cut LLM token costs by 70%–99% with zero dependencies.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-22c55e?style=flat-square" alt="Python 3.8+" />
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
- **Repeat-Read Deduplication:** Skips unchanged files read earlier in the same session (**99.95% saved**).
- **Local Similarity Cache:** Exact + related question cache returns answers in **&lt;1ms with 0 AI tokens**.
- **Smart Model Router (`route`):** Recommends `CACHE` → `LOCAL` → `FAST` → `BALANCED` → `DEEP` so you never waste an expensive model on a simple tweak.
- **Daily Quota & Save-Work Alerts:** 1-line status with **USD (`$`) & INR (`₹`) savings** plus automatic warnings at **50% (Yellow)**, **80% (Red + Save Work!)**, and **100% (Critical)**.
- **Pluggable Industry Audit Packs (0 tokens):** Built-in `general`, `adsense`, and `ecommerce` checklists.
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
| Repeat / related question | Full API call | `0 tok` (Local cache) | **100%** |
| SEO / AdSense / E-commerce audit | AI repo scan | `0 tok` (Local pack) | **100%** |

---

## 60-Second Plug & Play Setup

### Step 0 — Don't have Python installed?
Copy-paste **one line** for your OS:

```bash
# macOS
brew install python

# Windows (PowerShell)
winget install -e --id Python.Python.3.12

# Linux (Ubuntu/Debian)
sudo apt update && sudo apt install -y python3
```

> **No Python allowed on your machine?** Skip local install and use our zero-setup [GitHub Action](#github-action-zero-local-setup) below.

### Step 1 — Auto-Generate Your MCP Config
Run inside any project folder:

```bash
python3 ai_token_saver.py setup --daily-limit 100000
```

Copy-paste the printed JSON into any MCP-compatible AI app's settings:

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

### Optional 1-Line Install (`pipx` / `uvx`)

```bash
pipx install git+https://github.com/aonepixel/ai-token-saver-mcp.git
# or run without installing:
uvx --from git+https://github.com/aonepixel/ai-token-saver-mcp.git ai-token-saver map
```

---

## Copy-Paste CLI Cheatsheet

```bash
# Smart Model Router + Local Similarity Cache (0 tokens)
python3 ai_token_saver.py route "Fix button color"                  # -> FAST model
python3 ai_token_saver.py route "Design auth architecture" --json   # -> DEEP (auto-switch API)
python3 ai_token_saver.py cache add "Where is og image?" "public/og-image.png"
python3 ai_token_saver.py cache get "og image location?"            # -> Related HIT (0 tokens!)

# Token Firewall, Digest & Budget
python3 ai_token_saver.py read src/components/App.tsx               # Auto-digests if > 1,500 tok
python3 ai_token_saver.py read src/components/App.tsx --start 1 --end 80
python3 ai_token_saver.py digest src/                               # Signatures only (~80% smaller)
python3 ai_token_saver.py budget --top 10                           # Spot token-heavy files

# Repo Map, Token-Safe Search & Compact Diff
python3 ai_token_saver.py map --depth 3 --copy                      # Copy compact map to clipboard
python3 ai_token_saver.py search "checkout" src/                    # Skips huge/noisy files
python3 ai_token_saver.py diff --max-tokens 2000 --copy             # Compact git diff for PR review

# Zero-Token Industry Audit Packs (USA & India Ready)
python3 ai_token_saver.py audit --pack general                      # Hygiene + secrets + alt + SEO
python3 ai_token_saver.py audit --pack adsense                      # ads.txt, privacy, sitemap, OG
python3 ai_token_saver.py audit --pack ecommerce                    # Product JSON-LD, SKU, policies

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
      - uses: aonepixel/ai-token-saver-mcp@main
        with:
          pack: ecommerce   # general | adsense | ecommerce
```

---

## GitHub Topics (for Discovery & SEO)
`token-saver` • `time-saver` • `low-token` • `always-low-token` • `ai-token-saver` • `mcp` • `mcp-server` • `llm-cost-optimization` • `finops` • `ai-coding` • `zero-dependency` • `python` • `aone-pixel`

---

## License & Brand

MIT License — Copyright (c) 2026 **[Aone Pixel](https://aonepixel.com)** (`hello@aonepixel.com`).  
Free for personal, startup, agency, open-source, and commercial use worldwide.
