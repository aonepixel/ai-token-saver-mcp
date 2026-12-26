import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import ai_token_saver as ats  # noqa: E402
import ai_token_saver_mcp as mcp  # noqa: E402


class TestSecretBlockingAndRedaction(unittest.TestCase):
    def test_sensitive_paths(self):
        self.assertTrue(ats.is_sensitive_path(pathlib.Path(".env")))
        self.assertTrue(ats.is_sensitive_path(pathlib.Path(".env.production")))
        self.assertTrue(ats.is_sensitive_path(pathlib.Path("server.key")))
        self.assertTrue(ats.is_sensitive_path(pathlib.Path("cert.pem")))
        self.assertFalse(ats.is_sensitive_path(pathlib.Path(".env.example")))
        self.assertFalse(ats.is_sensitive_path(pathlib.Path("src/app.py")))

    def test_redact_known_patterns(self):
        samples = [
            "AKIAIOSFODNN7EXAMPLE",
            "sk_live_1234567890abcdef123456",
            "rk_test_1234567890abcdef123456",
            "sk-1234567890abcdefghij123456",
            "ghp_1234567890abcdefghij123456",
            "postgres://admin:s3cr3tpass@db.example.com/app",
            'password = "supersecretvalue"',
            'api_key: "abcd1234efgh"',
        ]
        for s in samples:
            redacted, count = ats.redact_secrets(s)
            self.assertGreater(count, 0, f"Expected redaction for: {s}")
            self.assertIn("REDACTED", redacted)

    def test_path_traversal_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "repo"
            root.mkdir()
            outside = pathlib.Path(td) / "outside.txt"
            outside.write_text("secret")
            self.assertIsNone(ats.safe_resolve_in_root(root, "../outside.txt"))
            self.assertIsNone(ats.safe_resolve_in_root(root, str(outside)))
            inside = root / "ok.txt"
            inside.write_text("ok")
            self.assertEqual(ats.safe_resolve_in_root(root, "ok.txt"), inside.resolve())

    def test_walk_repo_skips_sensitive_and_outside_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "repo"
            root.mkdir()
            outside = pathlib.Path(td) / "outside.txt"
            outside.write_text("nope")
            (root / ".env").write_text("SECRET=123456")
            (root / "ok.py").write_text("print('hi')\n")
            link = root / "leak.txt"
            try:
                os.symlink(outside, link)
            except OSError:
                pass
            found = {p.name for p in ats.walk_repo(root)}
            self.assertIn("ok.py", found)
            self.assertNotIn(".env", found)
            self.assertNotIn("leak.txt", found)

    def test_mcp_safe_read_never_dedups_blocked_file(self):
        mcp.READ_HISTORY.clear()
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / ".env").write_text("API_KEY=123456789")
            first = mcp.call_tool("safe_read", {"path": ".env"}, root)
            second = mcp.call_tool("safe_read", {"path": ".env"}, root)
            self.assertIn("SECURITY BLOCK", first)
            self.assertIn("SECURITY BLOCK", second)
            self.assertNotIn("DEDUP HIT", second)


class TestExactMatchCache(unittest.TestCase):
    def test_exact_match_only_and_redacts(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ats.cache_store(root, "Where is og image?", "public/og-image.png")
            hit = ats.cache_lookup(root, "  where is og image  ")
            self.assertIsNotNone(hit)
            self.assertEqual(hit["match"], "exact")
            self.assertEqual(hit["answer"], "public/og-image.png")
            # Related but different question must miss
            self.assertIsNone(ats.cache_lookup(root, "og image location?"))

            # Secret inside cached answer must be redacted
            ats.cache_store(root, "db url?", "postgres://user:mypassword@localhost/db")
            hit2 = ats.cache_lookup(root, "db url")
            self.assertNotIn("mypassword", hit2["answer"])
            self.assertIn("REDACTED", hit2["answer"])

    def test_hindi_punctuation_normalized(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ats.cache_store(root, "होम पेज कहाँ है।", "app/page.tsx")
            self.assertIsNotNone(ats.cache_lookup(root, "होम पेज कहाँ है"))


class TestAuditAndStrictMode(unittest.TestCase):
    def test_page_names_ignores_helpers(self):
        names = ats.page_names([
            "app/privacy-policy/page.tsx",
            "privacy.html",
            "lib/returnHelper.ts",
            "api/refund.ts",
            "components/termsBanner.tsx",
        ])
        self.assertIn("privacypolicy", names)
        self.assertIn("privacy", names)
        self.assertNotIn("returnhelper", names)
        self.assertNotIn("refund", names)
        self.assertNotIn("termsbanner", names)

    def test_audit_strict_exit_codes(self):
        script = str(ROOT_DIR / "ai_token_saver.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "index.html").write_text("<h1>Hello</h1>")
            r_strict = subprocess.run(
                [sys.executable, script, "--root", td, "audit", "--pack", "adsense", "--strict"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_strict.returncode, 1)
            r_normal = subprocess.run(
                [sys.executable, script, "--root", td, "audit", "--pack", "adsense"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_normal.returncode, 0)

    def test_audit_adsense_passes_when_complete(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            for fname in (
                "index.html",
                "robots.txt",
                "sitemap.xml",
                "ads.txt",
                "og-image.png",
                "privacy.html",
                "about.html",
                "contact.html",
                "terms.html",
            ):
                (root / fname).write_text("ok")
            args = argparse.Namespace(
                root=td, pack="adsense", json=True, strict=True, ignore=None
            )
            out = ats.cmd_audit(args)
            data = json.loads(out)
            self.assertTrue(all(data["checks"].values()), data["checks"])
            self.assertEqual(args.exit_code, 0)


class TestSetupWriteAndPreCommit(unittest.TestCase):
    def test_write_mcp_config_preserves_existing_servers(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / ".cursor" / "mcp.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(json.dumps({"mcpServers": {"other": {"command": "node"}}}))
            ats._write_mcp_config(cfg, "ai-token-saver-mcp", {"command": "python3", "args": []})
            data = json.loads(cfg.read_text())
            self.assertIn("other", data["mcpServers"])
            self.assertIn("ai-token-saver-mcp", data["mcpServers"])

    def test_check_secrets_staged_blocks_secret_and_env(self):
        script = str(ROOT_DIR / "ai_token_saver.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            subprocess.run(["git", "init", "-q", td], check=True)
            env_file = root / ".env"
            env_file.write_text("FOO=bar\n")
            subprocess.run(["git", "-C", td, "add", "-f", ".env"], check=True)
            r = subprocess.run(
                [sys.executable, script, "--root", td, "check-secrets", "--staged"],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 1)
            self.assertIn(".env", r.stdout)

            # Unstage .env and stage a clean file -> exit 0
            subprocess.run(["git", "-C", td, "rm", "--cached", "-q", ".env"], check=True)
            clean = root / "app.py"
            clean.write_text("print('hello')\n")
            subprocess.run(["git", "-C", td, "add", "app.py"], check=True)
            r_ok = subprocess.run(
                [sys.executable, script, "--root", td, "check-secrets", "--staged"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout)

            # Stage a file containing a payment secret key -> exit 1
            bad = root / "pay.py"
            bad.write_text('KEY = "sk_live_1234567890abcdef123456"\n')
            subprocess.run(["git", "-C", td, "add", "pay.py"], check=True)
            r_bad = subprocess.run(
                [sys.executable, script, "--root", td, "check-secrets", "--staged"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 1)
            self.assertIn("Payment Secret Key", r_bad.stdout)

    def test_install_pre_commit_hook_respects_existing_hook(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            subprocess.run(["git", "init", "-q", td], check=True)
            hook = root / ".git" / "hooks" / "pre-commit"
            hook.write_text("#!/bin/sh\necho custom\n")
            with self.assertRaises(ValueError):
                ats._install_pre_commit_hook(root, force=False)
            ats._install_pre_commit_hook(root, force=True)
            self.assertIn("ai-token-saver-mcp", hook.read_text())


class TestConfigDigestAndAuditFixes(unittest.TestCase):
    def test_audit_includes_fix_hints(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "index.html").write_text("<h1>Hi</h1>")
            args = argparse.Namespace(
                root=td, pack="adsense", json=False, strict=False, ignore=None
            )
            out = ats.cmd_audit(args)
            self.assertIn("-> Fix:", out)
            self.assertIn("privacy-policy", out)

    def test_project_config_controls_required_checks_and_extra_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "index.html").write_text("<h1>Hi</h1>")
            (root / "robots.txt").write_text("User-agent: *\n")
            (root / ".ai-token-saver.json").write_text(json.dumps({
                "ignore": ["generated"],
                "required_checks": ["robots.txt / robots.ts"],
                "extra_secret_patterns": [{"label": "Internal Token", "pattern": r"\bINT_[A-Z0-9]{12}\b"}],
            }))
            # Only robots.txt is required, so strict passes even though other checks are missing
            args = argparse.Namespace(
                root=td, pack="adsense", json=False, strict=True, ignore=None
            )
            ats.cmd_audit(args)
            self.assertEqual(args.exit_code, 0)

            # Custom secret pattern in non-ignored file fails strict audit
            (root / "app.py").write_text('TOK = "INT_ABCDEF123456"\n')
            args2 = argparse.Namespace(
                root=td, pack="adsense", json=False, strict=True, ignore=None
            )
            out2 = ats.cmd_audit(args2)
            self.assertEqual(args2.exit_code, 1)
            self.assertIn("Internal Token", out2)

    def test_digest_captures_methods_and_arrow_functions(self):
        py_src = "class Service:\n    def fetch_user(self, id: int) -> dict:\n        return {}\n"
        py_sigs = ats.extract_signatures(pathlib.Path("svc.py"), py_src)
        self.assertTrue(any("def fetch_user" in s for s in py_sigs), py_sigs)

        ts_src = (
            "const getTotal = async (items: Item[]) => {\n  return 0;\n};\n"
            "class Cart {\n  private async sync() {\n    if (true) { return; }\n  }\n}\n"
        )
        ts_sigs = ats.extract_signatures(pathlib.Path("cart.ts"), ts_src)
        self.assertTrue(any("getTotal" in s for s in ts_sigs), ts_sigs)
        self.assertTrue(any("sync" in s for s in ts_sigs), ts_sigs)
        self.assertFalse(any("if (true)" in s for s in ts_sigs), ts_sigs)


if __name__ == "__main__":
    unittest.main()
