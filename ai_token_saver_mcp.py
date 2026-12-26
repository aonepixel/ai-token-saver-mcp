#!/usr/bin/env python3
"""
AI Token Saver MCP Server (by Aone Pixel) — Zero-dependency local MCP gateway (JSON-RPC 2.0 over stdio).

Works with any MCP-compatible AI app on macOS, Linux, or Windows.

Key capabilities:
- Hard Token Firewall (`safe_read`): blocks giant files from blowing up context
- Repeat-read & screenshot SHA-256 deduplication
- Security guardrails: path-traversal block, secret-file block, output redaction
- Industry Audit Packs (`repo_audit`): general, adsense, ecommerce (0 tokens)
- Smart model tier router & local exact-match cache
- Daily token quota alerts (50% warn, 80% save-work alert, 100% critical)
- 100% local & private, zero pip install (Python 3.9+ stdlib only)

Copyright (c) 2026 Aone Pixel (https://aonepixel.com)
License: MIT
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

# Import sibling ai_token_saver.py engine
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ai_token_saver as ats  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "ai-token-saver-mcp"
SERVER_VERSION = ats.VERSION

SESSION_STATS = {
    "calls": 0,
    "tokens_saved": 0,
    "firewall_blocks": 0,
    "dedup_hits": 0,
    "total_ms": 0.0,
}

# Tracks (resolved_path, start_line, end_line) -> (mtime_ns, file_size, raw_tokens)
READ_HISTORY: Dict[tuple, tuple] = {}
# Tracks image SHA-256 -> (rel_path, est_tokens) for screenshot deduplication
IMAGE_HASH_SEEN: Dict[str, tuple] = {}

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "repo_map",
        "description": "Ultra-compact repository structure map. Skips node_modules, build artifacts, lockfiles, and flags token-heavy files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "depth": {"type": "integer", "default": 3, "description": "Directory depth"},
                "sizes": {"type": "boolean", "default": False, "description": "Include file sizes"},
            },
        },
    },
    {
        "name": "safe_read",
        "description": "Token Firewall file reader. Reads small files in full; automatically blocks giant files and returns a compact signature digest or preview instead of wasting thousands of tokens.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative or absolute file path"},
                "max_tokens": {"type": "integer", "default": 1500, "description": "Token budget cap"},
                "start_line": {"type": "integer", "description": "Optional start line (1-indexed)"},
                "end_line": {"type": "integer", "description": "Optional end line (inclusive)"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "repo_digest",
        "description": "Extract only imports, exports, classes, and function signatures from a file or folder (typically 70-90% fewer tokens).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "File or directory path"},
                "max_files": {"type": "integer", "default": 20},
            },
            "required": ["target"],
        },
    },
    {
        "name": "repo_search",
        "description": "Token-safe regex search that skips noisy/oversized files and caps matches per file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Text or regex pattern"},
                "path": {"type": "string", "description": "Optional subdirectory"},
                "max_total": {"type": "integer", "default": 40},
            },
            "required": ["query"],
        },
    },
    {
        "name": "repo_budget",
        "description": "Identify the largest token-heavy files in the repository before reading them.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "top": {"type": "integer", "default": 12},
            },
        },
    },
    {
        "name": "repo_audit",
        "description": "Zero-token local audit with pluggable industry packs: general, adsense, or ecommerce.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": {
                    "type": "string",
                    "enum": ["general", "adsense", "ecommerce"],
                    "default": "general",
                },
            },
        },
    },
    {
        "name": "repo_diff",
        "description": "Compact git diff capped by max_tokens (excludes lockfiles and source maps).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "staged": {"type": "boolean", "default": False},
                "max_tokens": {"type": "integer", "default": 2000},
            },
        },
    },
    {
        "name": "route_query",
        "description": "Smart model router + local cache check. Checks exact cached answers first (0 tokens); otherwise recommends LOCAL, FAST, BALANCED, or DEEP model tier so you never burn an expensive model on a simple task.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "User question or task"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "cache_answer",
        "description": "Store a verified Q&A answer locally so future repeated questions return instantly with 0 tokens.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Original question"},
                "answer": {"type": "string", "description": "Verified concise answer"},
                "tier": {"type": "string", "default": "FAST"},
            },
            "required": ["query", "answer"],
        },
    },
    {
        "name": "daily_quota",
        "description": "Check or update daily token budget (shows used, remaining, USD/INR savings, and 50%/80%/100% save-work warnings).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "set", "reset"], "default": "status"},
                "tokens": {"type": "integer", "description": "Daily token limit when action=set"},
            },
        },
    },
    {
        "name": "distill_text",
        "description": "Strip HTML, scripts, styles, nav/footer, and repeated boilerplate from web search results or pages — cuts web tokens 80-95%.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw HTML or web text to compress"},
                "max_tokens": {"type": "integer", "default": 800},
            },
            "required": ["text"],
        },
    },
    {
        "name": "media_brief",
        "description": "Low-token inspector & strategy for Images, PDFs, and Videos (recommends low-res / page_text / transcript-first & extracts compact PDF preview if pdftotext exists).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to image, PDF, or video file"},
                "max_tokens": {"type": "integer", "default": 600},
            },
            "required": ["path"],
        },
    },
    {
        "name": "session_roi",
        "description": "Show cumulative tokens, estimated USD, and time saved during this MCP session.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def call_tool(name: str, args: Dict[str, Any], root: Path) -> str:
    t0 = time.perf_counter()
    SESSION_STATS["calls"] += 1
    saved = 0
    fw = False

    if name == "repo_map":
        ns = argparse.Namespace(
            root=str(root),
            depth=int(args.get("depth", 3)),
            max_per_dir=20,
            max_kb=150,
            sizes=bool(args.get("sizes", False)),
            ignore=None,
        )
        out = ats.cmd_map(ns)
    elif name == "safe_read":
        req_path = Path(str(args["path"]))
        resolved = (req_path if req_path.is_absolute() else (root / req_path)).resolve()
        s_line = args.get("start_line")
        e_line = args.get("end_line")
        key = (str(resolved), s_line, e_line)
        deduped = False
        safe_target = ats.safe_resolve_in_root(root, str(args["path"]))
        is_allowed = safe_target is not None and not ats.is_sensitive_path(safe_target)
        if is_allowed and safe_target.exists() and safe_target.is_file():
            try:
                st = safe_target.stat()
                sig = (st.st_mtime_ns, st.st_size)
                prev = READ_HISTORY.get(key)
                if prev and prev[0] == sig[0] and prev[1] == sig[1]:
                    saved = prev[2]
                    SESSION_STATS["dedup_hits"] += 1
                    deduped = True
                    rel = safe_target.relative_to(root) if safe_target.is_relative_to(root) else safe_target
                    out = (
                        f"# DEDUP HIT: {rel}\n"
                        "Unchanged since last read in this session — reuse earlier context."
                    )
            except OSError:
                pass
        if not deduped:
            out, used, raw, fw = ats.safe_read_file(
                root,
                str(args["path"]),
                max_tokens=int(args.get("max_tokens", 1500)),
                start_line=s_line,
                end_line=e_line,
            )
            saved = max(0, raw - used)
            if fw:
                SESSION_STATS["firewall_blocks"] += 1
            if is_allowed and safe_target.exists() and safe_target.is_file():
                try:
                    st = safe_target.stat()
                    READ_HISTORY[key] = (st.st_mtime_ns, st.st_size, raw)
                except OSError:
                    pass
    elif name == "repo_digest":
        ns = argparse.Namespace(
            root=str(root),
            target=str(args["target"]),
            max_files=int(args.get("max_files", 20)),
            max_lines=60,
        )
        out = ats.cmd_digest(ns)
    elif name == "repo_search":
        ns = argparse.Namespace(
            root=str(root),
            query=str(args["query"]),
            path=args.get("path"),
            max_kb=200,
            max_per_file=5,
            max_total=int(args.get("max_total", 40)),
            case_sensitive=False,
            ignore=None,
        )
        out = ats.cmd_search(ns)
    elif name == "repo_budget":
        ns = argparse.Namespace(
            root=str(root),
            top=int(args.get("top", 12)),
            ignore=None,
        )
        out = ats.cmd_budget(ns)
    elif name == "repo_audit":
        ns = argparse.Namespace(
            root=str(root),
            pack=str(args.get("pack", "general")),
            json=False,
            ignore=None,
        )
        out = ats.cmd_audit(ns)
    elif name == "repo_diff":
        ns = argparse.Namespace(
            root=str(root),
            staged=bool(args.get("staged", False)),
            context=2,
            max_tokens=int(args.get("max_tokens", 2000)),
        )
        out = ats.cmd_diff(ns)
    elif name == "route_query":
        res = ats.route_query(str(args["query"]), root=root)
        if res["tier"] in ("CACHE", "LOCAL"):
            saved = 1500
        lines = [
            f"# Route: {res['tier']} ({res['elapsed_ms']}ms)",
            f"- Models: {', '.join(res['models'])}",
            f"- Reason: {res['reason']}",
            f"- Impact: {res['savings_hint']}",
        ]
        if res.get("suggested_command"):
            lines.append(f"- Run first: `{res['suggested_command']}`")
        if res.get("cached_answer"):
            lines.append(f"\n## Cached Answer\n{res['cached_answer']}")
        out = "\n".join(lines)
    elif name == "cache_answer":
        entry = ats.cache_store(
            root,
            str(args["query"]),
            str(args["answer"]),
            tier=str(args.get("tier", "FAST")),
        )
        out = f"Cached answer for \"{entry['query']}\" locally (0 tokens for future repeat queries)."
    elif name == "daily_quota":
        ns = argparse.Namespace(
            root=str(root),
            quota_action=str(args.get("action", "status")),
            tokens=int(args.get("tokens", ats.DEFAULT_DAILY_LIMIT)),
        )
        return ats.cmd_quota(ns)
    elif name == "distill_text":
        compact, used, orig = ats.distill_content(
            str(args["text"]),
            max_tokens=int(args.get("max_tokens", 800)),
        )
        saved = max(0, orig - used)
        out = f"# Distilled Web/Text\n\n{compact}"
    elif name == "media_brief":
        resolved = ats.safe_resolve_in_root(root, str(args["path"]))
        if resolved is None:
            out = f"[SECURITY BLOCK] Path outside repository root is not allowed: {args['path']}"
        elif ats.is_sensitive_path(resolved):
            out = f"[SECURITY BLOCK] Sensitive file blocked: {resolved.name}"
        else:
            img_hash = ats.file_sha256(resolved) if resolved.exists() and resolved.is_file() else None
            if img_hash and img_hash in IMAGE_HASH_SEEN and resolved.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".avif"}:
                prev_rel, prev_tok = IMAGE_HASH_SEEN[img_hash]
                saved = prev_tok
                SESSION_STATS["dedup_hits"] += 1
                out = (
                    f"# SCREENSHOT DEDUP HIT (sha256:{img_hash})\n"
                    f"Identical image already analyzed earlier in this session (`{prev_rel}`). "
                    "Reuse earlier analysis — 0 extra vision tokens needed."
                )
            else:
                out, used, raw = ats.inspect_media(
                    root,
                    str(args["path"]),
                    max_tokens=int(args.get("max_tokens", 600)),
                )
                saved = max(0, raw - used)
                if img_hash and resolved.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".avif"}:
                    rel = resolved.relative_to(root) if resolved.is_relative_to(root) else resolved
                    IMAGE_HASH_SEEN[img_hash] = (str(rel), raw)
    elif name == "session_roi":
        total_saved = SESSION_STATS["tokens_saved"]
        est_usd = (total_saved / 1_000_000) * 3.0
        est_sec = total_saved / 2500.0
        return (
            "# AI Token Saver MCP — Session ROI\n"
            f"- Tool calls: {SESSION_STATS['calls'] - 1}\n"
            f"- Firewall blocks (giant files prevented): {SESSION_STATS['firewall_blocks']}\n"
            f"- Repeat-read dedup hits (unchanged files skipped): {SESSION_STATS['dedup_hits']}\n"
            f"- Total tokens saved: ~{total_saved:,}\n"
            f"- Estimated cost saved (@ $3/1M tok): ~${est_usd:.4f}\n"
            f"- Estimated processing time saved: ~{est_sec:.1f}s\n"
            f"- Total local compute time: {SESSION_STATS['total_ms']:.0f}ms"
        )
    else:
        raise ValueError(f"Unknown tool: {name}")

    elapsed_ms = (time.perf_counter() - t0) * 1000
    SESSION_STATS["tokens_saved"] += saved
    SESSION_STATS["total_ms"] += elapsed_ms

    if name == "safe_read":
        out += "\n\n" + ats.format_receipt(ats.estimate_tokens(len(out)), ats.estimate_tokens(len(out)) + saved, elapsed_ms, firewall=fw, root=root)
    return out


def send_response(msg: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="AI Token Saver MCP server by Aone Pixel (stdio)")
    parser.add_argument("--root", default=".", help="Repository root directory")
    cli_args = parser.parse_args()
    root = Path(cli_args.root).resolve()

    for raw_line in sys.stdin:
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            req = json.loads(raw_line)
        except json.JSONDecodeError:
            continue

        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}

        # Notifications have no id
        if req_id is None:
            continue

        if method == "initialize":
            send_response({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            })
        elif method == "tools/list":
            send_response({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOLS},
            })
        elif method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            try:
                text = call_tool(tool_name, tool_args, root)
                send_response({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": text}],
                        "isError": False,
                    },
                })
            except Exception as exc:
                send_response({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                })
        elif method == "ping":
            send_response({"jsonrpc": "2.0", "id": req_id, "result": {}})
        else:
            send_response({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            })


if __name__ == "__main__":
    main()
