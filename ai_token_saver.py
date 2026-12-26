#!/usr/bin/env python3
"""
AI Token Saver MCP (by Aone Pixel) — Fast, zero-dependency CLI to save AI tokens & time in any repository.

Works with any MCP-compatible AI app or model tier.
Outputs compact, high-signal context so you stop wasting tokens on huge files,
build folders, lockfiles, and noisy grep dumps.

Copyright (c) 2026 Aone Pixel (https://aonepixel.com)
License: MIT
Requires: Python 3.9+ (stdlib only, no pip install needed)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

VERSION = "1.1.0"

DEFAULT_IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".vercel",
    ".wrangler",
    "dist",
    "build",
    "out",
    "coverage",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".venv",
    "venv",
    "env",
    "target",
    "vendor",
    ".idea",
    ".vscode",
    ".DS_Store",
}

DEFAULT_IGNORE_FILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "Cargo.lock",
    "poetry.lock",
    "composer.lock",
    ".DS_Store",
    "tsconfig.tsbuildinfo",
    ".aone_token_cache.json",
    ".aone_token_budget.json",
}

CONFIG_FILENAME = ".ai-token-saver.json"


def load_project_config(root: Path) -> dict:
    """Load optional per-repo .ai-token-saver.json config (safe defaults on missing/invalid file)."""
    cfg_path = root / CONFIG_FILENAME
    default = {"ignore": [], "extra_secret_patterns": [], "required_checks": None}
    if not cfg_path.exists():
        return default
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return default
    except (OSError, json.JSONDecodeError):
        return default

    ignore = [str(x) for x in data.get("ignore", []) if isinstance(x, str)]
    compiled_patterns: List[Tuple[str, re.Pattern[str]]] = []
    for item in data.get("extra_secret_patterns", []):
        if isinstance(item, dict) and item.get("pattern"):
            label = str(item.get("label", "Custom Secret"))
            try:
                compiled_patterns.append((label, re.compile(str(item["pattern"]))))
            except re.error:
                continue
        elif isinstance(item, str) and item:
            try:
                compiled_patterns.append(("Custom Secret", re.compile(item)))
            except re.error:
                continue
    req_raw = data.get("required_checks")
    required_checks = [str(x) for x in req_raw if isinstance(x, str)] if isinstance(req_raw, list) else None
    return {
        "ignore": ignore,
        "extra_secret_patterns": compiled_patterns,
        "required_checks": required_checks,
    }

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".avif",
    ".mp4", ".mov", ".avi", ".webm", ".mkv", ".mp3", ".wav", ".ogg", ".flac",
    ".zip", ".tar", ".gz", ".7z", ".rar", ".pdf", ".woff", ".woff2", ".ttf",
    ".otf", ".eot", ".wasm", ".so", ".dylib", ".dll", ".exe", ".bin", ".pyc",
    ".sqlite", ".db", ".parquet",
}

CODE_EXTS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs",
    ".java", ".kt", ".swift", ".rb", ".php", ".cs", ".cpp", ".c", ".h",
    ".css", ".scss", ".html", ".astro", ".vue", ".svelte",
}

# Generic credential & key patterns (redacted before sending context to any AI)
SECRET_PATTERNS = [
    ("Cloud Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Payment Secret Key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("API Secret Key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("Provider API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("VCS Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

BLOCKED_SECRET_FILES = {
    ".env", ".env.local", ".env.production", ".env.development",
    "id_rsa", "id_ed25519", "id_ecdsa", "credentials.json",
    "service-account.json", ".npmrc", ".pypirc", ".netrc",
}
BLOCKED_SECRET_EXTS = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}


def is_sensitive_path(path: Path) -> bool:
    name = path.name.lower()
    if name == ".env.example":
        return False
    if name in BLOCKED_SECRET_FILES or name.startswith(".env."):
        return True
    if path.suffix.lower() in BLOCKED_SECRET_EXTS:
        return True
    return False


def safe_resolve_in_root(root: Path, user_path: str) -> Optional[Path]:
    """Prevent path traversal outside repository root (prompt-injection guardrail)."""
    try:
        candidate = Path(user_path)
        resolved = (candidate if candidate.is_absolute() else (root / candidate)).resolve()
        if not resolved.is_relative_to(root.resolve()):
            return None
        return resolved
    except (OSError, ValueError):
        return None


# NAME=value or "name": "value" where the name suggests a credential
ASSIGNMENT_RE = re.compile(
    r"""(?i)((?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key|database_url)[A-Za-z0-9_]*["']?\s*[:=]\s*)"""
    r"""("[^"\n]{4,}"|'[^'\n]{4,}'|(?<==)[^\s"'(){},;]{6,})"""
)
URL_CRED_RE = re.compile(r"([a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(@)")


def redact_secrets(text: str) -> Tuple[str, int]:
    """Mask accidental secret tokens before returning text to any AI model."""
    redacted_count = 0
    out = text
    for label, pat in SECRET_PATTERNS:
        def _repl(m: re.Match[str], lbl: str = label) -> str:
            nonlocal redacted_count
            redacted_count += 1
            return f"[REDACTED_{lbl.upper().replace(' ', '_').replace('/', '_')}]"
        out = pat.sub(_repl, out)
    out, n1 = ASSIGNMENT_RE.subn(r"\1[REDACTED]", out)
    out, n2 = URL_CRED_RE.subn(r"\1[REDACTED]\2", out)
    return out, redacted_count + n1 + n2


def file_sha256(path: Path) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except OSError:
        return None


def estimate_tokens(char_count: int) -> int:
    return max(1, (char_count + 3) // 4) if char_count > 0 else 0


def human_size(num: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024:
            return f"{num:.0f}{unit}" if unit == "B" else f"{num:.1f}{unit}"
        num /= 1024
    return f"{num:.1f}TB"


def is_ignored_dir(name: str, extra: set[str]) -> bool:
    return name in DEFAULT_IGNORE_DIRS or name in extra


def walk_repo(
    root: Path,
    extra_ignore: Optional[set[str]] = None,
    max_file_bytes: int = 512_000,
    include_large: bool = False,
) -> Iterable[Path]:
    extra = extra_ignore or set()
    root_resolved = Path(root).resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if not is_ignored_dir(d, extra)
        )
        for fname in sorted(filenames):
            if fname in DEFAULT_IGNORE_FILES:
                continue
            p = Path(dirpath) / fname
            safe = safe_resolve_in_root(root_resolved, str(p.resolve()))
            if safe is None or is_sensitive_path(p) or is_sensitive_path(safe):
                continue
            if p.suffix.lower() in BINARY_EXTS:
                continue
            try:
                size = p.stat().st_size
            except OSError:
                continue
            if not include_large and size > max_file_bytes:
                continue
            yield p


def safe_read_text(path: Path, max_bytes: int = 512_000) -> Optional[str]:
    try:
        if path.stat().st_size > max_bytes:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:2048]:
        return None
    return data.decode("utf-8", errors="ignore")


def count_lines(path: Path) -> int:
    try:
        with path.open("rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def detect_stack(root: Path) -> List[str]:
    stack: List[str] = []
    pkg_path = root / "package.json"
    if pkg_path.exists():
        text = safe_read_text(pkg_path)
        if text:
            try:
                pkg = json.loads(text)
                deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
                for key, label in [
                    ("next", "Next.js"),
                    ("react", "React"),
                    ("vue", "Vue"),
                    ("nuxt", "Nuxt"),
                    ("astro", "Astro"),
                    ("svelte", "Svelte"),
                    ("tailwindcss", "Tailwind CSS"),
                    ("typescript", "TypeScript"),
                    ("vite", "Vite"),
                    ("express", "Express"),
                    ("prisma", "Prisma"),
                ]:
                    if key in deps:
                        stack.append(label)
            except json.JSONDecodeError:
                stack.append("Node.js")
    if (root / "pyproject.toml").exists() or (root / "requirements.txt").exists():
        stack.append("Python")
    if (root / "go.mod").exists():
        stack.append("Go")
    if (root / "Cargo.toml").exists():
        stack.append("Rust")
    return stack


def copy_to_clipboard(text: str) -> bool:
    for cmd in (["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"], ["clip"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text.encode("utf-8"), check=True)
                return True
            except (subprocess.SubprocessError, OSError):
                continue
    return False


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_map(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    extra = set(args.ignore or [])
    max_depth = args.depth
    lines: List[str] = []
    stack = detect_stack(root)
    header = f"# Repo Map: {root.name}"
    if stack:
        header += f" ({', '.join(stack)})"
    lines.append(header)

    file_count = 0
    skipped_large: List[Tuple[str, int]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
        dirnames[:] = sorted(d for d in dirnames if not is_ignored_dir(d, extra))
        if depth >= max_depth:
            dirnames[:] = []

        indent = "  " * depth
        if depth > 0:
            lines.append(f"{indent}{rel_dir.name}/")

        shown = 0
        for fname in sorted(filenames):
            if fname in DEFAULT_IGNORE_FILES:
                continue
            p = Path(dirpath) / fname
            try:
                size = p.stat().st_size
            except OSError:
                continue
            if size > args.max_kb * 1024 and p.suffix.lower() not in BINARY_EXTS:
                skipped_large.append((str(p.relative_to(root)), size))
            if shown >= args.max_per_dir:
                remaining = len(filenames) - shown
                lines.append(f"{indent}  ... (+{remaining} more files)")
                break
            tag = f" ({human_size(size)})" if args.sizes else ""
            lines.append(f"{indent}  {fname}{tag}")
            shown += 1
            file_count += 1

    lines.append(f"\nFiles listed: {file_count}")
    if skipped_large:
        lines.append("Large text files (avoid full AI read):")
        for rel, sz in sorted(skipped_large, key=lambda x: -x[1])[:8]:
            lines.append(f"  - {rel} ({human_size(sz)}, ~{estimate_tokens(sz):,} tokens)")
    return "\n".join(lines)


def extract_signatures(path: Path, text: str) -> List[str]:
    ext = path.suffix.lower()
    patterns: List[re.Pattern[str]] = []
    if ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
        patterns = [
            re.compile(r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|interface|type|enum)\s+[A-Za-z0-9_]+[^\n{]*"),
            re.compile(r"^\s*(?:async\s+)?function\s+[A-Za-z0-9_]+\s*\([^)]*\)"),
            re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+[A-Za-z0-9_]+\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z0-9_]+)\s*=>"),
            re.compile(r"^\s*(?:(?:public|private|protected|static|readonly|override|async)\s+)+[A-Za-z0-9_]+\s*\([^)]*\)"),
            re.compile(r"^\s+(?!if\b|for\b|while\b|switch\b|catch\b|return\b|new\b|throw\b|typeof\b)[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)\s*(?::\s*[^\{]+)?\{"),
            re.compile(r"^\s*import\s+.*from\s+['\"][^'\"]+['\"]"),
        ]
    elif ext == ".py":
        patterns = [
            re.compile(r"^\s*(?:async\s+)?def\s+[A-Za-z0-9_]+\s*\([^)]*\)(?:\s*->\s*[^:]+)?"),
            re.compile(r"^\s*class\s+[A-Za-z0-9_]+[^\n:]*"),
            re.compile(r"^\s*(?:from\s+\S+\s+)?import\s+.+"),
        ]
    elif ext == ".go":
        patterns = [
            re.compile(r"^func\s+(?:\([^)]*\)\s*)?[A-Za-z0-9_]+\s*\([^)]*\)"),
            re.compile(r"^type\s+[A-Za-z0-9_]+\s+(?:struct|interface)"),
        ]
    elif ext == ".rs":
        patterns = [
            re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+[A-Za-z0-9_]+[^\n{]*"),
            re.compile(r"^\s*(?:pub\s+)?(?:struct|enum|trait)\s+[A-Za-z0-9_]+"),
        ]

    hits: List[str] = []
    for i, line in enumerate(text.splitlines(), 1):
        for pat in patterns:
            if pat.search(line):
                hits.append(f"L{i}: {line.strip()[:120]}")
                break
    return hits


def cmd_digest(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    target = safe_resolve_in_root(root, args.target)
    if target is None or is_sensitive_path(target):
        sys.exit("Error: blocked (outside repository or sensitive file).")
    if not target.exists():
        sys.exit(f"Error: path not found: {target}")

    files = [target] if target.is_file() else [
        p for p in walk_repo(target) if p.suffix.lower() in CODE_EXTS
    ]
    out: List[str] = [f"# Digest: {target.name}"]
    saved_chars = 0
    total_chars = 0

    for p in files[: args.max_files]:
        text = safe_read_text(p)
        if text is None:
            continue
        total_chars += len(text)
        sigs = extract_signatures(p, text)
        rel = p.relative_to(root) if p.is_relative_to(root) else p.name
        line_ct = text.count("\n") + 1
        chunk = [f"\n## {rel} ({line_ct} lines, ~{estimate_tokens(len(text))} tok full)"]
        if sigs:
            chunk.extend(f"  {s}" for s in sigs[: args.max_lines])
        else:
            chunk.append("  (no top-level symbols detected)")
        block = "\n".join(chunk)
        saved_chars += max(0, len(text) - len(block))
        out.append(block)

    if total_chars > 0:
        pct = (saved_chars / total_chars) * 100
        out.append(
            f"\nToken estimate: ~{estimate_tokens(total_chars - saved_chars):,} vs ~{estimate_tokens(total_chars):,} full ({pct:.0f}% saved)"
        )
    return redact_secrets("\n".join(out))[0]


def cmd_search(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    scope = Path(args.path) if args.path else root
    scope = safe_resolve_in_root(root, str(scope))
    if scope is None or is_sensitive_path(scope):
        sys.exit("Error: blocked (outside repository or sensitive file).")
    if not scope.exists():
        sys.exit(f"Error: path not found: {scope}")

    flags = 0 if args.case_sensitive else re.IGNORECASE
    try:
        regex = re.compile(args.query, flags)
    except re.error as e:
        sys.exit(f"Invalid regex: {e}")

    extra = set(args.ignore or [])
    hits: List[str] = []
    total_matches = 0
    skipped_files = 0

    candidates = [scope] if scope.is_file() else walk_repo(scope, extra_ignore=extra, max_file_bytes=args.max_kb * 1024)
    for p in candidates:
        text = safe_read_text(p, max_bytes=args.max_kb * 1024)
        if text is None:
            skipped_files += 1
            continue
        file_hits = 0
        for i, line in enumerate(text.splitlines(), 1):
            if regex.search(line):
                total_matches += 1
                file_hits += 1
                if file_hits <= args.max_per_file and len(hits) < args.max_total:
                    rel = p.relative_to(root)
                    snippet = redact_secrets(line.strip())[0][:140]
                    hits.append(f"{rel}:{i}: {snippet}")
                if len(hits) >= args.max_total:
                    break
        if len(hits) >= args.max_total:
            break

    header = f"# Search `{args.query}` ({total_matches} matches shown/capped at {args.max_total})"
    if not hits:
        return header + "\nNo matches found."
    out = [header, *hits]
    if total_matches >= args.max_total:
        out.append("... (output capped to save tokens)")
    return "\n".join(out)


def cmd_budget(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    extra = set(args.ignore or [])
    items: List[Tuple[int, str, str]] = []
    total_bytes = 0

    for p in walk_repo(root, extra_ignore=extra, include_large=True):
        try:
            sz = p.stat().st_size
        except OSError:
            continue
        total_bytes += sz
        items.append((sz, str(p.relative_to(root)), human_size(sz)))

    items.sort(reverse=True)
    lines = [
        f"# Token Budget: {root.name}",
        f"Total text size: {human_size(total_bytes)} (~{estimate_tokens(total_bytes):,} tokens if read completely)",
        f"\nTop {args.top} largest files (avoid sending full contents to AI):",
    ]
    for sz, rel, hsz in items[: args.top]:
        lines.append(f"  - {rel}: {hsz} (~{estimate_tokens(sz):,} tok)")
    return "\n".join(lines)


def cmd_diff(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    if not shutil.which("git"):
        sys.exit("Error: git not found in PATH.")

    stat = subprocess.run(
        ["git", "-C", str(root), "diff", "--stat"],
        capture_output=True, text=True,
    )
    if stat.returncode != 0:
        sys.exit(f"Error: not a git repo or git failed: {stat.stderr.strip()}")

    diff_cmd = ["git", "-C", str(root), "diff", "-U" + str(args.context)]
    if args.staged:
        diff_cmd.append("--cached")
    diff_cmd.extend(["--", ".", ":(exclude)*.lock", ":(exclude)package-lock.json", ":(exclude)*.map"])
    diff_cmd.extend(f":(exclude,glob,icase)**/{n}" for n in sorted(BLOCKED_SECRET_FILES))
    diff_cmd.extend(f":(exclude,glob,icase)**/*{e}" for e in sorted(BLOCKED_SECRET_EXTS))
    diff_cmd.append(":(exclude,glob,icase)**/.env.*")
    diff_res = subprocess.run(diff_cmd, capture_output=True, text=True)

    text = redact_secrets(diff_res.stdout)[0]
    max_chars = args.max_tokens * 4
    truncated = False
    if len(text) > max_chars:
        text = text[:max_chars]
        truncated = True

    out = ["# Git Diff (Compact)", stat.stdout.strip() or "(no unstaged changes)"]
    if text.strip():
        out.append("```diff\n" + text.strip() + "\n```")
    if truncated:
        out.append(f"... (truncated at ~{args.max_tokens:,} tokens)")
    return "\n".join(out)


BUDGET_FILENAME = ".aone_token_budget.json"
DEFAULT_DAILY_LIMIT = 100_000
USD_PER_1M_TOK = 3.0
INR_PER_USD = 85.0


def _today_str() -> str:
    return time.strftime("%Y-%m-%d")


def _load_budget(root: Path) -> dict:
    path = root / BUDGET_FILENAME
    today = _today_str()
    default = {"date": today, "limit": DEFAULT_DAILY_LIMIT, "used": 0, "saved": 0}
    if not path.exists():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return default
        limit = int(data.get("limit", DEFAULT_DAILY_LIMIT))
        if data.get("date") != today:
            return {"date": today, "limit": limit, "used": 0, "saved": 0}
        return {
            "date": today,
            "limit": max(1, limit),
            "used": max(0, int(data.get("used", 0))),
            "saved": max(0, int(data.get("saved", 0))),
        }
    except (OSError, json.JSONDecodeError, ValueError):
        return default


def _save_budget(root: Path, state: dict) -> None:
    try:
        (root / BUDGET_FILENAME).write_text(json.dumps(state, indent=2), encoding="utf-8")
    except OSError:
        pass


def record_usage(root: Path, used_tokens: int, saved_tokens: int = 0) -> dict:
    state = _load_budget(root)
    state["used"] += max(0, int(used_tokens))
    state["saved"] += max(0, int(saved_tokens))
    _save_budget(root, state)
    return state


def _colorize(text: str, code: str) -> str:
    if sys.stdout.isatty():
        return f"\033[{code}m{text}\033[0m"
    return text


def format_receipt(
    used_tokens: int,
    raw_tokens: int = 0,
    elapsed_ms: float = 0.0,
    firewall: bool = False,
    root: Optional[Path] = None,
) -> str:
    saved = max(0, raw_tokens - used_tokens)
    est_usd = (saved / 1_000_000) * USD_PER_1M_TOK
    est_inr = est_usd * INR_PER_USD

    state = record_usage(root, used_tokens, saved) if root is not None else None
    if state is None:
        tag = "FIREWALL" if firewall else "ROI"
        parts = [f"[AI Token Saver {tag}] {elapsed_ms:.0f}ms | ~{used_tokens:,} tok used"]
        if saved > 0:
            parts.append(f"saved ~{saved:,} tok (~${est_usd:.4f} / ₹{est_inr:.2f})")
        return " | ".join(parts)

    total_used = state["used"]
    limit = state["limit"]
    left = max(0, limit - total_used)
    pct = (total_used / limit) * 100

    base = f"Used: {total_used:,}/{limit:,} tok ({pct:.0f}%) | Left: {left:,} tok"
    if saved > 0:
        base += f" | Saved: ~{saved:,} tok (~${est_usd:.3f}/₹{est_inr:.1f})"

    if pct >= 100:
        line = f"🚨 [LIMIT {pct:.0f}%] {base} | SAVE YOUR WORK NOW — daily limit reached!"
        return _colorize(line, "1;31")
    if pct >= 80:
        line = f"⚠️ [ALERT {pct:.0f}%] {base} | SAVE YOUR WORK — approaching daily limit!"
        return _colorize(line, "1;31")
    if pct >= 50:
        line = f"⚠️ [WARN {pct:.0f}%] {base} | Switch to FAST model or local cache"
        return _colorize(line, "1;33")

    tag = "FIREWALL" if firewall else "OK"
    line = f"[AI Token Saver {tag}] {elapsed_ms:.0f}ms | {base}"
    return _colorize(line, "32")


def safe_read_file(
    root: Path,
    rel_or_abs: str,
    max_tokens: int = 1500,
    start_line: Optional[int] = None,
    end_line: Optional[int] = None,
) -> Tuple[str, int, int, bool]:
    """
    Token Firewall: returns (output_text, used_tokens, raw_tokens, firewall_triggered).
    If the requested file fits in max_tokens (or a line range is given), returns content.
    Otherwise returns a compact signature digest + guidance instead of blowing up context.
    """
    target = safe_resolve_in_root(root, rel_or_abs)
    if target is None:
        return f"[SECURITY BLOCK] Path outside repository root is not allowed: {rel_or_abs}", 15, 0, True
    if is_sensitive_path(target):
        return f"[SECURITY BLOCK] Sensitive credential/env file blocked: {target.name}", 15, 0, True
    if not target.exists() or not target.is_file():
        return f"Error: file not found: {target}", 10, 0, False

    try:
        file_bytes = target.stat().st_size
    except OSError:
        return f"Error: cannot stat file: {target}", 10, 0, False

    raw_tokens = estimate_tokens(file_bytes)
    rel = target.relative_to(root) if target.is_relative_to(root) else target

    # Explicit line range: read only those lines (streaming, safe for huge files)
    if start_line is not None or end_line is not None:
        s = max(1, start_line or 1)
        e = end_line if end_line is not None else s + 199
        lines_out: List[str] = []
        max_chars = max_tokens * 4
        used_chars = 0
        try:
            with target.open("r", encoding="utf-8", errors="ignore") as f:
                for idx, line in enumerate(f, 1):
                    if idx < s:
                        continue
                    if idx > e:
                        break
                    entry = f"L{idx}: {line.rstrip()}"
                    if used_chars + len(entry) > max_chars:
                        lines_out.append(f"... (range capped at ~{max_tokens:,} tokens)")
                        break
                    lines_out.append(entry)
                    used_chars += len(entry) + 1
        except OSError as exc:
            return f"Error reading {rel}: {exc}", 10, raw_tokens, False
        body = f"# {rel} (L{s}-L{e})\n" + "\n".join(lines_out)
        body, _ = redact_secrets(body)
        used = estimate_tokens(len(body))
        return body, used, raw_tokens, False

    # Whole file fits safely inside token budget
    if raw_tokens <= max_tokens and file_bytes <= 512_000:
        text = safe_read_text(target, max_bytes=512_000)
        if text is None:
            return f"Skipped binary/unreadable file: {rel} ({human_size(file_bytes)})", 15, raw_tokens, True
        body = f"# {rel} (~{raw_tokens:,} tok)\n{text}"
        body, _ = redact_secrets(body)
        return body, estimate_tokens(len(body)), raw_tokens, False

    # Firewall triggered! Return compact digest / preview instead of raw dump
    if file_bytes <= 1_000_000 and target.suffix.lower() in CODE_EXTS:
        text = safe_read_text(target, max_bytes=1_000_000)
        if text:
            sigs = extract_signatures(target, text)
            line_ct = text.count("\n") + 1
            header = [
                f"# TOKEN FIREWALL: {rel}",
                f"Blocked full read ({human_size(file_bytes)}, ~{raw_tokens:,} tok > {max_tokens:,} budget).",
                f"Showing compact signature digest ({line_ct} lines total). Use start_line/end_line to read a specific section.",
                "",
            ]
            body = "\n".join(header + (sigs[:80] if sigs else ["(no top-level symbols detected)"]))
            return body, estimate_tokens(len(body)), raw_tokens, True

    # Very large data/JSON file: return head preview only
    preview = ""
    try:
        with target.open("r", encoding="utf-8", errors="ignore") as f:
            preview = f.read(600).replace("\n", " ")
    except OSError:
        pass
    body = (
        f"# TOKEN FIREWALL: {rel}\n"
        f"Blocked full read ({human_size(file_bytes)}, ~{raw_tokens:,} tok > {max_tokens:,} budget).\n"
        f"Preview (first 600 chars):\n{preview}...\n\n"
        f"Tip: Use `search` to find specific keys or `safe_read` with `start_line`/`end_line`."
    )
    return body, estimate_tokens(len(body)), raw_tokens, True


def cmd_read(args: argparse.Namespace) -> str:
    t0 = time.perf_counter()
    root = Path(args.root).resolve()
    body, used, raw, fw = safe_read_file(
        root,
        args.target,
        max_tokens=args.max_tokens,
        start_line=args.start,
        end_line=args.end,
    )
    ms = (time.perf_counter() - t0) * 1000
    return body + "\n\n" + format_receipt(used, raw, ms, firewall=fw, root=root)


PAGE_EXTS = {".html", ".htm", ".md", ".mdx", ".tsx", ".jsx", ".ts", ".js", ".astro", ".vue", ".svelte", ".php"}
NON_PAGE_DIRS = {"api", "components", "lib", "utils", "hooks", "tests", "__tests__"}


def page_names(paths: Iterable[str]) -> set[str]:
    """Route-like names: privacy.html and app/privacy-policy/page.tsx count, returnHelper.ts does not."""
    names: set[str] = set()
    for rel in paths:
        p = Path(rel.replace("\\", "/").lower())
        if p.suffix not in PAGE_EXTS or NON_PAGE_DIRS.intersection(p.parts[:-1]):
            continue
        name = p.stem
        if name in {"index", "page", "+page"}:
            name = p.parent.name
        names.add(name.replace("-", "").replace("_", ""))
    return names


AUDIT_FIX_HINTS = {
    "robots.txt / robots.ts": "Add public/robots.txt (or app/robots.ts)",
    "sitemap.xml / sitemap.ts": "Add public/sitemap.xml (or app/sitemap.ts)",
    "ads.txt": "Add public/ads.txt (or ads.txt) with your publisher ID",
    "og-image": "Add public/og-image.png (1200x630px)",
    "privacy page": "Add app/privacy-policy/page.tsx (or privacy.html)",
    "about page": "Add app/about/page.tsx (or about.html)",
    "contact page": "Add app/contact/page.tsx (or contact.html)",
    "terms page": "Add app/terms/page.tsx (or terms.html)",
    "Product JSON-LD schema": "Add <script type=\"application/ld+json\"> with @type \"Product\" on product pages",
    "Currency / priceCurrency": "Add priceCurrency (e.g. \"USD\" or \"INR\") to product data/schema",
    "SKU references": "Include a unique sku field in product objects/schema",
    "Cart / checkout flow": "Add an add-to-cart button or checkout route",
    "Shipping policy page": "Add app/shipping-policy/page.tsx (or shipping-policy.html)",
    "Refund / return policy page": "Add app/refund-policy/page.tsx (or refund-policy.html)",
    "Privacy policy page": "Add app/privacy-policy/page.tsx (or privacy.html)",
}


def cmd_audit(args: argparse.Namespace) -> str:
    t0 = time.perf_counter()
    root = Path(args.root).resolve()
    cfg = load_project_config(root)
    extra = set(args.ignore or []) | set(cfg["ignore"])
    all_secret_patterns = list(SECRET_PATTERNS) + list(cfg["extra_secret_patterns"])
    stack = detect_stack(root)
    pack = args.pack

    large_files: List[Tuple[str, int]] = []
    img_missing_alt: List[str] = []
    secrets_found: List[str] = []
    counts = Counter()
    all_rel_paths: set[str] = set()

    # E-commerce signal tracking
    ecom_signals = Counter()

    img_re = re.compile(r"<img\b(?![^>]*\balt=)[^>]*>", re.IGNORECASE)

    for p in walk_repo(root, extra_ignore=extra, include_large=True):
        rel = str(p.relative_to(root))
        all_rel_paths.add(rel.lower())
        try:
            sz = p.stat().st_size
        except OSError:
            continue
        if sz > 100 * 1024:
            large_files.append((rel, sz))
        if sz > 512 * 1024:
            continue
        text = safe_read_text(p)
        if text is None:
            continue

        if p.suffix.lower() in CODE_EXTS:
            counts["TODO/FIXME"] += len(re.findall(r"\b(?:TODO|FIXME)\b", text))
            counts["console.log"] += len(re.findall(r"\bconsole\.log\(", text))
            if p.suffix.lower() in {".tsx", ".jsx", ".html", ".astro", ".vue", ".svelte"}:
                for m in img_re.finditer(text):
                    line_no = text[: m.start()].count("\n") + 1
                    img_missing_alt.append(f"{rel}:{line_no}")
                if pack == "ecommerce":
                    if "application/ld+json" in text and "Product" in text:
                        ecom_signals["product_jsonld"] += 1
                    if re.search(r"\bpriceCurrency\b|\bcurrency\b", text):
                        ecom_signals["currency"] += 1
                    if re.search(r"\bsku\b", text, re.IGNORECASE):
                        ecom_signals["sku"] += 1
                    if re.search(r"\badd to cart\b|\bcheckout\b", text, re.IGNORECASE):
                        ecom_signals["cart_checkout"] += 1

        if p.name not in {".env.example"} and not rel.endswith((".md", ".txt")):
            for label, pat in all_secret_patterns:
                if pat.search(text):
                    secrets_found.append(f"{label} in {rel}")

    pages = page_names(all_rel_paths)
    basenames = {Path(path).name for path in all_rel_paths}

    def has_page(*names: str) -> bool:
        return not pages.isdisjoint(names)

    def has_file(*names: str) -> bool:
        return not basenames.isdisjoint(names)

    is_web = (
        any(s in stack for s in ("Next.js", "React", "Vue", "Nuxt", "Astro", "Svelte"))
        or has_file("index.html")
    )

    report = {
        "repo": root.name,
        "pack": pack,
        "stack": stack,
        "checks": {},
        "large_files": [{"path": r, "bytes": s, "tokens": estimate_tokens(s)} for r, s in sorted(large_files, key=lambda x: -x[1])[:10]],
        "img_missing_alt": img_missing_alt[:15],
        "potential_secrets": secrets_found[:10],
        "counts": dict(counts),
    }

    if pack == "adsense" or (pack == "general" and is_web):
        report["checks"] = {
            "robots.txt / robots.ts": has_file("robots.txt", "robots.ts", "robots.js"),
            "sitemap.xml / sitemap.ts": has_file("sitemap.xml", "sitemap.ts", "sitemap.js"),
            "ads.txt": has_file("ads.txt"),
            "og-image": any(p.name.startswith("og-image") for p in root.rglob("og-image*") if not any(part in DEFAULT_IGNORE_DIRS for part in p.parts)),
            "privacy page": has_page("privacy", "privacypolicy"),
            "about page": has_page("about", "aboutus"),
            "contact page": has_page("contact", "contactus"),
            "terms page": has_page("terms", "tos", "termsofservice", "termsofuse", "termsandconditions"),
        }
    elif pack == "ecommerce":
        report["checks"] = {
            "Product JSON-LD schema": ecom_signals["product_jsonld"] > 0,
            "Currency / priceCurrency": ecom_signals["currency"] > 0,
            "SKU references": ecom_signals["sku"] > 0,
            "Cart / checkout flow": ecom_signals["cart_checkout"] > 0,
            "Shipping policy page": has_page("shipping", "shippingpolicy", "delivery", "deliverypolicy"),
            "Refund / return policy page": has_page("refund", "refunds", "returns", "refundpolicy", "returnpolicy", "returnrefundpolicy", "refundandreturnpolicy"),
            "Privacy policy page": has_page("privacy", "privacypolicy"),
            "Terms page": has_page("terms", "tos", "termsofservice", "termsofuse", "termsandconditions"),
            "robots.txt / robots.ts": has_file("robots.txt", "robots.ts", "robots.js"),
            "sitemap.xml / sitemap.ts": has_file("sitemap.xml", "sitemap.ts", "sitemap.js"),
        }

    fixes = {
        label: AUDIT_FIX_HINTS[label]
        for label, ok in report["checks"].items()
        if not ok and label in AUDIT_FIX_HINTS
    }
    report["fixes"] = fixes

    req = cfg["required_checks"]
    if req is not None:
        required_ok = all(report["checks"].get(k, True) for k in req)
    else:
        required_ok = all(report["checks"].values())
    failed = bool(secrets_found) or not required_ok
    args.exit_code = 1 if getattr(args, "strict", False) and failed else 0

    if args.json:
        return json.dumps(report, indent=2)

    lines = [f"# Audit ({pack}): {root.name}" + (f" ({', '.join(stack)})" if stack else "")]
    if report["checks"]:
        title = "E-Commerce Checklist" if pack == "ecommerce" else "SEO / AdSense Checklist"
        lines.append(f"\n## {title}")
        for label, ok in report["checks"].items():
            mark = "[OK]" if ok else "[MISSING]"
            fix_hint = f"  -> Fix: {fixes[label]}" if label in fixes else ""
            lines.append(f"  {mark} {label}{fix_hint}")

    lines.append("\n## Code Signals")
    lines.append(f"  TODO/FIXME: {counts['TODO/FIXME']}")
    lines.append(f"  console.log: {counts['console.log']}")
    lines.append(f"  <img> missing alt: {len(img_missing_alt)}")
    for item in img_missing_alt[:8]:
        lines.append(f"    - {item}")

    lines.append("\n## Security")
    if secrets_found:
        for s in secrets_found[:8]:
            lines.append(f"  [WARN] {s}")
    else:
        lines.append("  [OK] No common hardcoded secret patterns found")

    if report["large_files"]:
        lines.append("\n## Token-Heavy Files (>100KB)")
        for lf in report["large_files"][:8]:
            lines.append(f"  - {lf['path']} ({human_size(lf['bytes'])}, ~{lf['tokens']:,} tok)")

    body = "\n".join(lines)
    ms = (time.perf_counter() - t0) * 1000
    return body + "\n\n" + format_receipt(estimate_tokens(len(body)), elapsed_ms=ms, root=root)


# ---------------------------------------------------------------------------
# Smart Model Router & Local Exact-Match Cache (0 tokens)
# ---------------------------------------------------------------------------

CACHE_FILENAME = ".aone_token_cache.json"


def _normalize_query(text: str) -> str:
    """Ignore only case, extra spaces and trailing punctuation. Works in any language."""
    return " ".join(text.casefold().split()).rstrip(" ?.!\u0964")


def _load_cache(root: Path) -> List[dict]:
    path = root / CACHE_FILENAME
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_cache(root: Path, entries: List[dict]) -> None:
    path = root / CACHE_FILENAME
    path.write_text(json.dumps(entries[-200:], indent=2, ensure_ascii=False), encoding="utf-8")


def cache_lookup(root: Path, query: str) -> Optional[dict]:
    """Return a cached answer only for the same question."""
    norm = _normalize_query(query)
    for entry in reversed(_load_cache(root)):
        if norm and norm == _normalize_query(entry.get("query", "")):
            return {**entry, "match": "exact", "score": 1.0}
    return None


def cache_store(root: Path, query: str, answer: str, tier: str = "unknown") -> dict:
    entries = _load_cache(root)
    norm = _normalize_query(query)
    entries = [e for e in entries if _normalize_query(e.get("query", "")) != norm]
    entry = {
        "query": redact_secrets(query.strip())[0],
        "norm": norm,
        "answer": redact_secrets(answer.strip())[0],
        "tier": tier,
        "ts": int(time.time()),
    }
    entries.append(entry)
    _save_cache(root, entries)
    return entry


def route_query(query: str, root: Optional[Path] = None) -> dict:
    """Classify a prompt into LOCAL / FAST / BALANCED / DEEP with 0 tokens."""
    t0 = time.perf_counter()
    q_low = query.lower()

    # 1. Check local cache first (exact question match)
    if root is not None:
        hit = cache_lookup(root, query)
        if hit:
            ms = (time.perf_counter() - t0) * 1000
            return {
                "tier": "CACHE",
                "models": ["none (local cache hit)"],
                "reason": f"Matched previous {hit['match']} question (score {hit['score']}): \"{hit['query']}\"",
                "suggested_command": None,
                "cached_answer": hit["answer"],
                "savings_hint": "100% tokens saved (0 API calls)",
                "elapsed_ms": round(ms, 2),
            }

    # 2. Check if AI Token Saver CLI/MCP handles it locally with 0 AI tokens
    local_rules = [
        (["adsense", "ads.txt", "seo audit", "audit", "missing alt", "secret", "sitemap", "robots"], "ai-token-saver audit --pack adsense"),
        (["ecommerce", "e-commerce", "sku", "checkout", "shipping policy", "refund policy"], "ai-token-saver audit --pack ecommerce"),
        (["repo map", "folder structure", "file list", "list files", "project structure"], "ai-token-saver map --depth 3"),
        (["token budget", "largest file", "big files", "heavy file", "token heavy"], "ai-token-saver budget --top 12"),
        (["git diff", "review diff", "changed lines", "what changed"], "ai-token-saver diff"),
    ]
    for keywords, cmd in local_rules:
        if any(kw in q_low for kw in keywords):
            ms = (time.perf_counter() - t0) * 1000
            return {
                "tier": "LOCAL",
                "models": ["none (0-token local tool)"],
                "reason": "AI Token Saver MCP can answer this deterministically without calling any AI model.",
                "suggested_command": cmd,
                "savings_hint": "100% tokens saved (0 API calls)",
                "elapsed_ms": round(ms, 2),
            }

    # 3. Score prompt complexity for model tiering
    score = 0
    deep_kw = [
        "architecture", "refactor", "migration", "security", "vulnerability",
        "race condition", "memory leak", "deadlock", "algorithm", "distributed",
        "system design", "redesign", "multi-file", "performance bottleneck",
        "root cause", "database schema", "auth flow", "encryption",
    ]
    balanced_kw = [
        "bug", "error", "fix", "implement", "feature", "api", "endpoint",
        "component", "hook", "state", "responsive", "integration", "test",
        "debug", "optimize", "typescript", "build fail", "deploy",
    ]
    fast_kw = [
        "typo", "rename", "color", "css", "font", "padding", "margin", "text",
        "copy", "translate", "summary", "summarize", "explain", "what is",
        "ye kya", "meaning", "comment", "format", "readme", "title", "alt text",
    ]

    for kw in deep_kw:
        if kw in q_low:
            score += 3
    for kw in balanced_kw:
        if kw in q_low:
            score += 1
    for kw in fast_kw:
        if kw in q_low:
            score -= 1

    word_count = len(query.split())
    if word_count > 60:
        score += 2
    elif word_count <= 12:
        score -= 1

    ms = (time.perf_counter() - t0) * 1000
    if score >= 3:
        return {
            "tier": "DEEP",
            "models": ["Deep Reasoning Tier (High-capacity model)"],
            "reason": "Complex / architectural / security task where a strong reasoning model avoids costly retries.",
            "suggested_command": "ai-token-saver digest <target>",
            "savings_hint": "Use digest/safe_read first to avoid wasting high-tier tokens on huge files.",
            "elapsed_ms": round(ms, 2),
        }
    if score >= 1:
        return {
            "tier": "BALANCED",
            "models": ["Balanced Tier (Standard mid-range model)"],
            "reason": "Standard coding/debugging task — balanced model gives best accuracy per dollar.",
            "suggested_command": "ai-token-saver read <file>",
            "savings_hint": "Saves ~40-60% cost vs deep reasoning tier with similar accuracy.",
            "elapsed_ms": round(ms, 2),
        }
    return {
        "tier": "FAST",
        "models": ["Fast Tier (Lightweight low-cost model)"],
        "reason": "Simple question or small tweak — no need to burn a high/expensive model.",
        "suggested_command": None,
        "savings_hint": "Saves ~75-90% cost & runs 3-5x faster vs deep reasoning tier.",
        "elapsed_ms": round(ms, 2),
    }


def cmd_route(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    res = route_query(args.query, root=root)
    if args.json:
        return json.dumps(res, indent=2, ensure_ascii=False)
    lines = [
        f"# Route Recommendation: {res['tier']} ({res['elapsed_ms']}ms)",
        f"- Models: {', '.join(res['models'])}",
        f"- Reason: {res['reason']}",
        f"- Impact: {res['savings_hint']}",
    ]
    if res.get("suggested_command"):
        lines.append(f"- Run first: `{res['suggested_command']}`")
    if res.get("cached_answer"):
        lines.append(f"\n## Cached Answer\n{res['cached_answer']}")
    return "\n".join(lines)


def cmd_cache(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    action = args.cache_action
    if action == "add":
        entry = cache_store(root, args.query, args.answer, tier=args.tier)
        return f"Cached query: \"{entry['query']}\" ({CACHE_FILENAME})"
    if action == "get":
        hit = cache_lookup(root, args.query)
        if not hit:
            return "Cache MISS — no exact answer found."
        return (
            f"# Cache HIT ({hit['match']}, score {hit['score']})\n"
            f"Original Q: {hit['query']}\n\n"
            f"{hit['answer']}\n\n"
            "[AI Token Saver CACHE] 0 tok spent | 100% saved"
        )
    if action == "list":
        entries = _load_cache(root)
        if not entries:
            return "Cache is empty."
        lines = [f"# Local Cache ({len(entries)} entries in {CACHE_FILENAME})"]
        for i, e in enumerate(entries[-20:], 1):
            lines.append(f"  {i}. [{e.get('tier', '?')}] {e.get('query', '')}")
        return "\n".join(lines)
    if action == "clear":
        path = root / CACHE_FILENAME
        if path.exists():
            path.unlink()
        return "Cache cleared."
    return "Unknown cache action."


def cmd_quota(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    action = args.quota_action
    state = _load_budget(root)
    if action == "set":
        state["limit"] = max(1, int(args.tokens))
        _save_budget(root, state)
    elif action == "add":
        state["used"] += max(0, int(args.tokens))
        _save_budget(root, state)
    elif action == "reset":
        state["used"] = 0
        state["saved"] = 0
        _save_budget(root, state)

    used = state["used"]
    limit = state["limit"]
    left = max(0, limit - used)
    pct = (used / limit) * 100
    saved_usd = (state["saved"] / 1_000_000) * USD_PER_1M_TOK
    saved_inr = saved_usd * INR_PER_USD
    base = f"Used: {used:,}/{limit:,} tok ({pct:.0f}%) | Left: {left:,} tok | Saved today: {state['saved']:,} tok (~${saved_usd:.3f}/₹{saved_inr:.1f})"
    if pct >= 100:
        return _colorize(f"🚨 [LIMIT {pct:.0f}%] {base} | SAVE YOUR WORK NOW!", "1;31")
    if pct >= 80:
        return _colorize(f"⚠️ [ALERT {pct:.0f}%] {base} | SAVE YOUR WORK — approaching daily limit!", "1;31")
    if pct >= 50:
        return _colorize(f"⚠️ [WARN {pct:.0f}%] {base} | Over 50% used — prefer FAST model/cache", "1;33")
    return _colorize(f"[AI Token Saver OK] {base}", "32")


def distill_content(raw_text: str, max_tokens: int = 800) -> Tuple[str, int, int]:
    """Strip HTML/web noise, scripts, styles, SVGs & extra whitespace to cut web-search tokens 80-95%."""
    orig_tokens = estimate_tokens(len(raw_text))
    text = redact_secrets(raw_text)[0]
    # Remove noisy HTML blocks
    text = re.sub(r"<(script|style|noscript|svg|header|footer|nav|aside)[^>]*>.*?</\1>", " ", text, flags=re.IGNORECASE | re.DOTALL)
    # Remove HTML comments
    text = re.sub(r"<!--.*?-->", " ", text, flags=re.DOTALL)
    # Strip remaining HTML tags
    text = re.sub(r"<[^>]+>", " ", text)
    # Collapse whitespace & blank lines
    lines = [re.sub(r"\s+", " ", ln).strip() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln and len(ln) > 2]
    compact = "\n".join(lines)
    # Deduplicate consecutive/repeated boilerplate lines
    seen: set[str] = set()
    unique_lines: List[str] = []
    for ln in lines:
        key = ln.lower()
        if key in seen and len(ln) < 120:
            continue
        seen.add(key)
        unique_lines.append(ln)
    compact = "\n".join(unique_lines)

    max_chars = max_tokens * 4
    truncated = False
    if len(compact) > max_chars:
        compact = compact[:max_chars].rstrip() + f"\n... (capped at ~{max_tokens:,} tokens)"
        truncated = True
    used_tokens = estimate_tokens(len(compact))
    return compact, used_tokens, orig_tokens


def cmd_distill(args: argparse.Namespace) -> str:
    t0 = time.perf_counter()
    root = Path(args.root).resolve()
    if args.stdin:
        raw = sys.stdin.read()
        label = "stdin"
    else:
        target = safe_resolve_in_root(root, args.target)
        if target is None or is_sensitive_path(target):
            sys.exit("Error: blocked (outside repository or sensitive file).")
        if not target.exists():
            sys.exit(f"Error: file not found: {target}")
        raw = target.read_text(encoding="utf-8", errors="ignore")
        label = str(target.relative_to(root) if target.is_relative_to(root) else target)

    compact, used, orig = distill_content(raw, max_tokens=args.max_tokens)
    ms = (time.perf_counter() - t0) * 1000
    body = f"# Distilled Web/Text: {label}\n\n{compact}"
    return body + "\n\n" + format_receipt(used, orig, ms, firewall=(used < orig), root=root)


def inspect_media(root: Path, rel_or_abs: str, max_tokens: int = 800) -> Tuple[str, int, int]:
    """Low-token strategy advisor & safe preview for Images, PDFs, and Videos."""
    target = safe_resolve_in_root(root, rel_or_abs)
    if target is None:
        return f"[SECURITY BLOCK] Path outside repository root is not allowed: {rel_or_abs}", 15, 0
    if is_sensitive_path(target):
        return f"[SECURITY BLOCK] Sensitive credential/env file blocked: {target.name}", 15, 0
    if not target.exists() or not target.is_file():
        return f"Error: file not found: {target}", 10, 0

    size = target.stat().st_size
    ext = target.suffix.lower()
    rel = target.relative_to(root) if target.is_relative_to(root) else target
    lines = [f"# Media Brief: {rel} ({human_size(size)})"]
    raw_est = 0
    used_est = 0

    if ext in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".avif"}:
        dims = None
        if shutil.which("sips"):
            res = subprocess.run(
                ["sips", "-g", "pixelWidth", "-g", "pixelHeight", str(target)],
                capture_output=True, text=True,
            )
            w = re.search(r"pixelWidth:\s*(\d+)", res.stdout)
            h = re.search(r"pixelHeight:\s*(\d+)", res.stdout)
            if w and h:
                dims = (int(w.group(1)), int(h.group(1)))
        raw_est = 1600 if dims and max(dims) > 1024 else 800
        low_est = 258
        if dims:
            lines.append(f"- Dimensions: {dims[0]}x{dims[1]}px")
        lines.append(f"- Est. vision tokens: ~{raw_est:,} (high detail) vs ~{low_est:,} (low detail)")
        lines.append("- Token-saving strategy:")
        lines.append("  1. Use `low` media resolution unless reading tiny text/UI details (~70-85% saved).")
        lines.append("  2. Resize large images to max 1024px wide before uploading.")
        used_est = low_est

    elif ext == ".pdf":
        page_count = 0
        try:
            data = target.read_bytes()
            page_count = len(re.findall(rb"/Type\s*/Page\b(?!s)", data))
        except OSError:
            pass
        page_count = max(1, page_count)
        raw_est = page_count * 1200  # visual page reading cost approx
        lines.append(f"- Estimated pages: ~{page_count}")
        lines.append(f"- Raw visual read cost: ~{raw_est:,} tokens (if all pages sent as images)")
        lines.append("- Token-saving strategy:")
        lines.append("  1. Extract `page_text` layer first instead of `page_image` (~75-90% saved).")
        lines.append("  2. Read only relevant page ranges (e.g., pages 1-5), never the entire PDF.")
        if shutil.which("pdftotext"):
            res = subprocess.run(
                ["pdftotext", "-f", "1", "-l", "3", str(target), "-"],
                capture_output=True, text=True,
            )
            if res.returncode == 0 and res.stdout.strip():
                preview, prev_tok, _ = distill_content(res.stdout, max_tokens=min(max_tokens, 600))
                lines.append(f"\n## Compact Text Preview (pages 1-3)\n{preview}")
                used_est = prev_tok
        else:
            lines.append("  3. Tip: Install `poppler` (`pdftotext`) for instant 0-token local text extraction.")
            used_est = estimate_tokens(len("\n".join(lines)))

    elif ext in {".mp4", ".mov", ".webm", ".mkv", ".avi"}:
        # Rough estimate: 1 min @ 1 FPS low-res ~15k tok; high-res 1 FPS ~60k+ tok
        est_mb = max(0.1, size / (1024 * 1024))
        raw_est = int(est_mb * 1500)
        lines.append("- Raw video read risk: VERY HIGH (frames + audio multiply token cost fast).")
        lines.append("- Token-saving strategy:")
        lines.append("  1. Request `transcript` first instead of full audio + frames (~85-95% saved).")
        lines.append("  2. Sample at `0.1 - 0.2 FPS` (1 frame every 5-10s) with `low` resolution.")
        lines.append("  3. Inspect only the target timestamp window (StartTime/EndTime).")
        used_est = min(raw_est, 1200)

    else:
        lines.append("- Unsupported media type for specialized advice; use `safe_read` if text.")
        used_est = 30

    body = "\n".join(lines)
    return body, used_est, raw_est


def cmd_media(args: argparse.Namespace) -> str:
    t0 = time.perf_counter()
    root = Path(args.root).resolve()
    body, used, raw = inspect_media(root, args.target, max_tokens=args.max_tokens)
    ms = (time.perf_counter() - t0) * 1000
    return body + "\n\n" + format_receipt(used, raw, ms, firewall=(raw > used), root=root)


def render_brand_banner(force: bool = False) -> str:
    """Render a crisp, bold AONE PIXEL logo mark and readable block wordmark for CLI display."""
    use_color = force or sys.stdout.isatty()

    def c(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if use_color else text

    logo = [
        f"     {c('██', '32')} {c('██', '92')}",
        f"     {c('██', '92')} {c('██', '32')}",
        f"  {c('██', '97')} {c('▓▓', '92')} {c('██', '32')}",
        f"  {c('██', '97')} {c('██', '97')}   ",
        "          ",
    ]
    aone = [
        " █████╗  ██████╗ ███╗   ██╗███████╗",
        "██╔══██╗██╔═══██╗████╗  ██║██╔════╝",
        "███████║██║   ██║██╔██╗ ██║█████╗  ",
        "██╔══██║██║   ██║██║╚██╗██║██╔══╝  ",
        "██║  ██║╚██████╔╝██║ ╚████║███████╗",
    ]
    pixel = [
        "██████╗ ██╗██╗  ██╗███████╗██╗     ",
        "██╔══██╗██║╚██╗██╔╝██╔════╝██║     ",
        "██████╔╝██║ ╚███╔╝ █████╗  ██║     ",
        "██╔═══╝ ██║ ██╔██╗ ██╔══╝  ██║     ",
        "██║     ██║██╔╝ ██╗███████╗███████╗",
    ]
    lines = [
        f"{l}   {c(a, '1;97')}   {c(p, '1;92')}"
        for l, a, p in zip(logo, aone, pixel)
    ]
    lines.append(
        " " * 13
        + c(
            f"AI Token Saver MCP  •  Always-Low-Token & Time-Saving  •  v{VERSION}",
            "90",
        )
    )
    return "\n" + "\n".join(lines) + "\n"


def _mcp_config_path(client: str, root: Path) -> Path:
    """Return the standard MCP config file path for supported AI apps."""
    home = Path.home()
    if client == "claude":
        if sys.platform == "darwin":
            return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        if os.name == "nt":
            appdata = os.environ.get("APPDATA")
            return (Path(appdata) if appdata else home / "AppData" / "Roaming") / "Claude" / "claude_desktop_config.json"
        return home / ".config" / "Claude" / "claude_desktop_config.json"
    if client == "cursor":
        return root / ".cursor" / "mcp.json"
    if client == "vscode":
        return root / ".vscode" / "mcp.json"
    raise ValueError(f"Unsupported client: {client}")


def _write_mcp_config(cfg_path: Path, server_name: str, server_entry: dict, root_key: str = "mcpServers") -> None:
    """Safely merge our MCP server entry into an existing JSON config without clobbering others."""
    existing: dict = {}
    if cfg_path.exists():
        raw = cfg_path.read_text(encoding="utf-8").strip()
        if raw:
            existing = json.loads(raw)
            if not isinstance(existing, dict):
                raise ValueError(f"Existing config is not a JSON object: {cfg_path}")
    servers = existing.get(root_key)
    if servers is None:
        servers = {}
    if not isinstance(servers, dict):
        raise ValueError(f"Existing `{root_key}` is not a JSON object: {cfg_path}")
    servers[server_name] = server_entry
    existing[root_key] = servers
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")


def cmd_setup(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    mcp_script = (Path(__file__).resolve().parent / "ai_token_saver_mcp.py").resolve()
    py_cmd = "python3" if shutil.which("python3") else "python"

    server_entry = {
        "command": py_cmd,
        "args": [str(mcp_script), "--root", str(root)],
    }
    client = getattr(args, "client", None)
    root_key = "servers" if client == "vscode" else "mcpServers"
    config = {root_key: {"ai-token-saver-mcp": server_entry}}
    config_json = json.dumps(config, indent=2)

    if args.daily_limit:
        state = _load_budget(root)
        state["limit"] = max(1, int(args.daily_limit))
        _save_budget(root, state)

    written_note = ""
    if getattr(args, "write", False):
        if not client:
            sys.exit("Error: --write requires --client (claude, cursor, or vscode).")
        cfg_path = _mcp_config_path(client, root)
        try:
            _write_mcp_config(cfg_path, "ai-token-saver-mcp", server_entry, root_key=root_key)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            sys.exit(f"Error updating {cfg_path}: {exc}")
        written_note = f"- Written to: `{cfg_path}` (merged safely; other MCP servers preserved)\n"

    lines = [
        "# AI Token Saver MCP — Plug & Play Setup (by Aone Pixel)",
        f"- Python detected: `{py_cmd}`",
        f"- Repo root: `{root}`",
        f"- Daily token limit: `{_load_budget(root)['limit']:,}` tokens (change via `quota set <tokens>`)",
        written_note.rstrip("\n"),
        "",
        "## Config JSON" if written_note else "## Paste this into any MCP-compatible AI app's config",
        "",
        "```json",
        config_json,
        "```",
        "",
        "Done! Restart your AI app and ask it to run `repo_audit` or `safe_read`.",
    ]
    return "\n".join(line for line in lines if line is not None)


def _scan_text_for_secrets(text: str, rel: str, extra_patterns: Optional[List[Tuple[str, re.Pattern[str]]]] = None) -> List[str]:
    findings: List[str] = []
    for label, pat in list(SECRET_PATTERNS) + list(extra_patterns or []):
        if pat.search(text):
            findings.append(f"{label} in {rel}")
    return findings


def _install_pre_commit_hook(root: Path, force: bool = False) -> Path:
    hooks_dir = root / ".git" / "hooks"
    if not hooks_dir.exists():
        raise ValueError(f"Not a git repository (missing {hooks_dir})")
    hook_path = hooks_dir / "pre-commit"
    marker = "# ai-token-saver-mcp pre-commit secret check"
    if hook_path.exists() and not force:
        existing = hook_path.read_text(encoding="utf-8", errors="ignore")
        if marker not in existing:
            raise ValueError(f"Existing pre-commit hook found at {hook_path}. Re-run with --force to replace it.")
    script_path = Path(__file__).resolve()
    py_cmd = "python3" if shutil.which("python3") else "python"
    content = (
        "#!/bin/sh\n"
        f"{marker}\n"
        f'exec "{py_cmd}" "{script_path}" --root "$(git rev-parse --show-toplevel)" check-secrets --staged\n'
    )
    hook_path.write_text(content, encoding="utf-8")
    try:
        hook_path.chmod(hook_path.stat().st_mode | 0o111)
    except OSError:
        pass
    return hook_path


def cmd_check_secrets(args: argparse.Namespace) -> str:
    """Scan staged git files (or repo files) for sensitive paths and known secret patterns."""
    root = Path(args.root).resolve()
    if getattr(args, "install_hook", False):
        try:
            hook_path = _install_pre_commit_hook(root, force=getattr(args, "force", False))
        except (OSError, ValueError) as exc:
            sys.exit(f"Error installing hook: {exc}")
        args.exit_code = 0
        return f"Installed pre-commit secret check at: {hook_path}"

    cfg = load_project_config(root)
    extra_pats = list(cfg["extra_secret_patterns"])
    findings: List[str] = []
    if getattr(args, "staged", False):
        if not shutil.which("git"):
            sys.exit("Error: git not found in PATH.")
        res = subprocess.run(
            ["git", "-C", str(root), "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            sys.exit(f"Error: git diff --cached failed: {res.stderr.strip()}")
        rel_files = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        for rel in rel_files:
            p = Path(rel)
            if is_sensitive_path(p):
                findings.append(f"Sensitive file staged: {rel}")
                continue
            show = subprocess.run(
                ["git", "-C", str(root), "show", f":{rel}"],
                capture_output=True, text=True, errors="ignore",
            )
            if show.returncode == 0:
                findings.extend(_scan_text_for_secrets(show.stdout, rel, extra_patterns=extra_pats))
    else:
        for p in walk_repo(root, extra_ignore=set(cfg["ignore"]), include_large=False):
            rel = str(p.relative_to(root))
            if p.name == ".env.example" or rel.endswith((".md", ".txt")):
                continue
            text = safe_read_text(p)
            if text is not None:
                findings.extend(_scan_text_for_secrets(text, rel, extra_patterns=extra_pats))

    if findings:
        args.exit_code = 1
        lines = [
            f"# Secret Check FAILED ({len(findings)} issue(s) found)",
            *[f"  [BLOCK] {item}" for item in findings[:25]],
            "",
            "Remove/rotate the secret before committing. (Note: regex checks cannot catch every possible secret.)",
        ]
        return "\n".join(lines)

    args.exit_code = 0
    scope = "staged files" if getattr(args, "staged", False) else "repository"
    return f"# Secret Check OK\nNo blocked files or common hardcoded secret patterns found in {scope}."


def cmd_prompt(args: argparse.Namespace) -> str:
    root = Path(args.root).resolve()
    parts: List[str] = []

    map_args = argparse.Namespace(
        root=str(root), depth=2, max_per_dir=15, sizes=False, max_kb=150, ignore=args.ignore
    )
    parts.append(cmd_map(map_args))

    if shutil.which("git"):
        st = subprocess.run(
            ["git", "-C", str(root), "status", "-s"],
            capture_output=True, text=True,
        )
        if st.returncode == 0 and st.stdout.strip():
            parts.append("\n# Changed Files\n" + st.stdout.strip())

    if args.task:
        parts.append(
            f"\n# Task\n{args.task}\n"
            "(Instructions: Reply in the user's language. Be concise. Return only changed lines/code. No filler.)"
        )

    text = "\n\n".join(parts)
    max_chars = args.max_tokens * 4
    if len(text) > max_chars:
        text = text[:max_chars] + f"\n... (capped at ~{args.max_tokens:,} tokens)"
    return text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ai-token-saver",
        description="AI Token Saver MCP (by Aone Pixel) — Cut AI token usage & time in any repository.",
    )
    p.add_argument("--version", action="version", version=f"ai-token-saver-mcp {VERSION} (by Aone Pixel)")
    p.add_argument("--root", default=".", help="Repository root path (default: current directory)")
    p.add_argument("--ignore", nargs="*", help="Extra directory names to ignore")
    p.add_argument("--copy", action="store_true", help="Copy output to clipboard")

    sub = p.add_subparsers(dest="command", required=True)

    pm = sub.add_parser("map", help="Compact repo structure map")
    pm.add_argument("--depth", type=int, default=3)
    pm.add_argument("--max-per-dir", type=int, default=20)
    pm.add_argument("--max-kb", type=int, default=150)
    pm.add_argument("--sizes", action="store_true")
    pm.set_defaults(func=cmd_map)

    pd = sub.add_parser("digest", help="Extract imports/classes/function signatures only")
    pd.add_argument("target", help="File or directory path")
    pd.add_argument("--max-files", type=int, default=25)
    pd.add_argument("--max-lines", type=int, default=60)
    pd.set_defaults(func=cmd_digest)

    ps = sub.add_parser("search", help="Token-safe regex search (skips huge/noisy files)")
    ps.add_argument("query", help="Text or regex pattern")
    ps.add_argument("path", nargs="?", help="Optional subdirectory to search")
    ps.add_argument("--max-kb", type=int, default=200)
    ps.add_argument("--max-per-file", type=int, default=5)
    ps.add_argument("--max-total", type=int, default=40)
    ps.add_argument("-s", "--case-sensitive", action="store_true")
    ps.set_defaults(func=cmd_search)

    pb = sub.add_parser("budget", help="Show largest token-heavy files in the repo")
    pb.add_argument("--top", type=int, default=15)
    pb.set_defaults(func=cmd_budget)

    pdf = sub.add_parser("diff", help="Compact git diff ready for AI code review")
    pdf.add_argument("--staged", action="store_true")
    pdf.add_argument("-U", "--context", type=int, default=2)
    pdf.add_argument("--max-tokens", type=int, default=2500)
    pdf.set_defaults(func=cmd_diff)

    pr = sub.add_parser("read", help="Token Firewall: safe file read (auto-digests huge files)")
    pr.add_argument("target", help="File path to read")
    pr.add_argument("--max-tokens", type=int, default=1500)
    pr.add_argument("--start", type=int, default=None, help="Start line (1-indexed)")
    pr.add_argument("--end", type=int, default=None, help="End line (inclusive)")
    pr.set_defaults(func=cmd_read)

    pa = sub.add_parser("audit", help="Zero-token SEO/AdSense/e-commerce/security quick audit")
    pa.add_argument("--pack", choices=["general", "adsense", "ecommerce"], default="general")
    pa.add_argument("--json", action="store_true")
    pa.add_argument("--strict", action="store_true", help="Exit 1 if a check is missing or a secret is found")
    pa.set_defaults(func=cmd_audit)

    prt = sub.add_parser("route", help="Auto-recommend model tier (LOCAL/CACHE/FAST/BALANCED/DEEP) for a question")
    prt.add_argument("query", help="Question or task text")
    prt.add_argument("--json", action="store_true", help="JSON output for programmatic model switching")
    prt.set_defaults(func=cmd_route)

    pc = sub.add_parser("cache", help="Local exact-question cache (0 tokens)")
    pc_sub = pc.add_subparsers(dest="cache_action", required=True)
    pc_add = pc_sub.add_parser("add", help="Save a Q&A pair locally")
    pc_add.add_argument("query")
    pc_add.add_argument("answer")
    pc_add.add_argument("--tier", default="FAST")
    pc_add.set_defaults(func=cmd_cache)
    pc_get = pc_sub.add_parser("get", help="Lookup exact cached answer")
    pc_get.add_argument("query")
    pc_get.set_defaults(func=cmd_cache)
    pc_list = pc_sub.add_parser("list", help="List cached questions")
    pc_list.set_defaults(func=cmd_cache)
    pc_clear = pc_sub.add_parser("clear", help="Clear local cache")
    pc_clear.set_defaults(func=cmd_cache)

    pq = sub.add_parser("quota", help="Check or configure daily token budget & save-work warnings")
    pq_sub = pq.add_subparsers(dest="quota_action", required=True)
    pq_status = pq_sub.add_parser("status", help="Show today's usage, remaining tokens, and warnings")
    pq_status.set_defaults(func=cmd_quota)
    pq_set = pq_sub.add_parser("set", help="Set daily token limit")
    pq_set.add_argument("tokens", type=int)
    pq_set.set_defaults(func=cmd_quota)
    pq_add = pq_sub.add_parser("add", help="Manually log tokens used")
    pq_add.add_argument("tokens", type=int)
    pq_add.set_defaults(func=cmd_quota)
    pq_reset = pq_sub.add_parser("reset", help="Reset today's usage counter")
    pq_reset.set_defaults(func=cmd_quota)

    pdis = sub.add_parser("distill", help="Strip HTML/web noise & boilerplate to cut web-search tokens 80-95%%")
    pdis.add_argument("target", nargs="?", default="", help="Local HTML/MD/TXT file")
    pdis.add_argument("--stdin", action="store_true", help="Read raw web/HTML text from stdin")
    pdis.add_argument("--max-tokens", type=int, default=800)
    pdis.set_defaults(func=cmd_distill)

    pmed = sub.add_parser("media", help="Low-token strategy & preview for images, PDFs, and videos")
    pmed.add_argument("target", help="Path to image, PDF, or video file")
    pmed.add_argument("--max-tokens", type=int, default=600)
    pmed.set_defaults(func=cmd_media)

    pset = sub.add_parser("setup", help="Plug-and-play setup wizard (prints or writes MCP config JSON)")
    pset.add_argument("--daily-limit", type=int, default=None, help="Optionally set daily token budget")
    pset.add_argument("--client", choices=["claude", "cursor", "vscode"], default=None, help="Target AI app for MCP config")
    pset.add_argument("--write", action="store_true", help="Write/merge MCP config into the selected --client file")
    pset.set_defaults(func=cmd_setup)

    pcs = sub.add_parser("check-secrets", help="Scan staged files or repo for secrets (pre-commit friendly)")
    pcs.add_argument("--staged", action="store_true", help="Scan only git staged files")
    pcs.add_argument("--install-hook", action="store_true", help="Install a git pre-commit hook in .git/hooks/")
    pcs.add_argument("--force", action="store_true", help="Overwrite an existing non-aone pre-commit hook")
    pcs.set_defaults(func=cmd_check_secrets)

    pp = sub.add_parser("prompt", help="Build a compact copy-paste context pack for any AI")
    pp.add_argument("--task", default="", help="Short task description")
    pp.add_argument("--max-tokens", type=int, default=1500)
    pp.set_defaults(func=cmd_prompt)

    return p


def main() -> None:
    parser = build_parser()
    # Show the bold AONE PIXEL banner when run interactively with no args or --help
    if len(sys.argv) == 1:
        print(render_brand_banner(force=sys.stdout.isatty()))
        parser.print_help()
        return
    if any(flag in sys.argv[1:] for flag in ("-h", "--help")) and sys.stdout.isatty():
        print(render_brand_banner(force=True))
    args = parser.parse_args()
    output = args.func(args)
    if args.command == "setup" and not getattr(args, "json", False):
        print(render_brand_banner(force=sys.stdout.isatty()))
    if args.copy:
        copied = copy_to_clipboard(output)
        print(output)
        if copied:
            print(f"\n[Copied ~{estimate_tokens(len(output)):,} tokens to clipboard]", file=sys.stderr)
    else:
        print(output)
    if getattr(args, "exit_code", 0):
        sys.exit(args.exit_code)


if __name__ == "__main__":
    main()
