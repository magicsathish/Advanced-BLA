import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import advanced_bla as abla


class TestAdvancedBLA(unittest.TestCase):
    def test_missing_seed_hard_fails(self):
        env = os.environ.copy()
        env.pop("ABLA_PRIVATE_SEED", None)
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "harden-web", tmp],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 2)
            self.assertIn("ERR_MISSING_PRIVATE_SEED", res.stderr)

    def test_low_entropy_and_repeating_seed_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.js").write_text('const a = "https://example.com/api/v1/test";\n', encoding="utf-8")
            for bad_seed in ["a" * 40, "abcd" * 10, "12341234123412341234123412341234"]:
                env = os.environ.copy()
                env["ABLA_PRIVATE_SEED"] = bad_seed
                res = subprocess.run(
                    [sys.executable, str(ROOT / "advanced_bla.py"), "harden-web", tmp, "--dry-run"],
                    cwd=tmp,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 2)
                self.assertIn("ERR_WEAK_PRIVATE_SEED", res.stderr)

    def test_target_dir_seed_resolution_and_weak_seed_reject(self):
        env = os.environ.copy()
        env.pop("ABLA_PRIVATE_SEED", None)
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other_cwd:
            proj = Path(tmp)
            (proj / ".abla-seed").write_text("short_seed\n", encoding="utf-8")
            (proj / "app.js").write_text('const a = "https://example.com/api/v1/test";\n', encoding="utf-8")
            res_weak = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "harden-web", str(proj), "--dry-run"],
                cwd=other_cwd,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_weak.returncode, 2)
            self.assertIn("ERR_WEAK_PRIVATE_SEED", res_weak.stderr)

            (proj / ".abla-seed").write_text("TargetSeed_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345" + "\n", encoding="utf-8")
            res_ok = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "harden-web", str(proj), "--dry-run"],
                cwd=other_cwd,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_ok.returncode, 0)

    def test_init_seed_checks_target_parent_gitignore(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            res = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "init-seed", "--out", str(repo / ".abla-seed")],
                cwd=tmp,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("ERR_GITIGNORE_MISSING", res.stderr)

    def test_all_opaque_predicate_families_never_fail(self):
        for p, r in abla.OPAQUE_PREDICATE_FAMILIES:
            for x in range(0, 30):
                for y in range(0, 30):
                    sx = x & 0x1FFF
                    sy = y & 0x1FFF
                    lhs = (p * sx * sx + r) % p
                    rhs = (sy * sy) % p
                    self.assertNotEqual(lhs, rhs)

    def test_polymorphic_seed_divergence_blocks_static_stripper(self):
        d1 = abla.generate_r8_dictionary("seed_alpha_" + "x" * 32, "salt1", count=50)
        d2 = abla.generate_r8_dictionary("seed_beta__" + "y" * 32, "salt1", count=50)
        self.assertNotEqual(d1, d2)

    def test_android_harden_randomized_methods_java_escaped_r8_warning_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            pkg_dir = proj / "app/src/main/kotlin/com/magicsathish/demo"
            pkg_dir.mkdir(parents=True)
            (proj / "app/proguard-rules.pro").write_text("-keep class * { *; }\n", encoding="utf-8")
            # Intentionally disabled R8 minification to test r8MinifyWarning detection
            (proj / "app/build.gradle.kts").write_text(
                "android { buildTypes { release { isMinifyEnabled = false } } }\n",
                encoding="utf-8",
            )
            main_kt = pkg_dir / "MainActivity.kt"
            main_kt.write_text(
                'package com.magicsathish.demo\n'
                'fun ABLA_PROTECT(key: String, value: String): String = value\n'
                'class MainActivity {\n'
                '    val ep1 = ABLA_PROTECT("secret_api_key", "https://example.com/secret1")\n'
                '    val esc = ABLA_PROTECT("quoted_val", "hello \\"world\\"")\n'
                '}\n',
                encoding="utf-8",
            )
            java_file = pkg_dir / "LegacyBridge.java"
            java_file.write_text(
                'package com.magicsathish.demo;\n'
                'public class LegacyBridge {\n'
                '    String ep2 = ABLA_PROTECT("legacy_ep", "https://example.com/secret2");\n'
                '}\n',
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["ABLA_PRIVATE_SEED"] = "TestPrivateSeed_MagicSathish_2026_SecureKey_999"

            res = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "harden-android", str(proj), "--apply"],
                env=env, capture_output=True, text=True, check=True,
            )
            out_json = json.loads(res.stdout)
            self.assertIn("r8MinifyWarning", out_json)
            self.assertEqual(out_json["protectedStringsCount"], 3)

            self.assertNotIn("https://example.com/secret1", main_kt.read_text(encoding="utf-8"))
            self.assertNotIn("https://example.com/secret2", java_file.read_text(encoding="utf-8"))
            vault_text = (pkg_dir / "AblaStringVault.kt").read_text(encoding="utf-8")
            # Zero key name leakage & zero brand banner
            self.assertNotIn("secret_api_key", vault_text)
            self.assertNotIn("legacy_ep", vault_text)
            self.assertNotIn("Advanced-BLA", vault_text)
            self.assertIn(".evaluateState(", vault_text)
            self.assertIn("proguard-abla.pro", (proj / "app/proguard-rules.pro").read_text(encoding="utf-8"))

            # Second apply must not accumulate stale AblaShadow*.kt files
            subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "harden-android", str(proj), "--apply"],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(len(list(pkg_dir.glob("AblaShadow*.kt"))), 1)

            res_res = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "restore", str(proj)],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertTrue(json.loads(res_res.stdout)["sha256Verified"])
            self.assertIn("ABLA_PROTECT", main_kt.read_text(encoding="utf-8"))
            self.assertIn("ABLA_PROTECT", java_file.read_text(encoding="utf-8"))
            self.assertFalse((pkg_dir / "AblaStringVault.kt").exists())
            self.assertFalse((proj / ".abla-hardened").exists())

    def test_web_full_pack_hides_algorithms_comments_and_executes_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            js_file = Path(tmp) / "engine.js"
            js_file.write_text(
                "// SECRET ALGORITHM COMMENT\n"
                "/* Multi-line proprietary header */\n"
                'const MELAKARTAS = ["கனகாங்கி", "தீரசங்கராபரணம்"];\n'
                "function clusterTamilSyllables(w) { return Array.from(w); }\n"
                'console.log(MELAKARTAS[1] + ":" + clusterTamilSyllables("அகர").join("-"));\n',
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["ABLA_PRIVATE_SEED"] = "TestPrivateSeed_MagicSathish_2026_SecureKey_999"

            res = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "harden-web", str(js_file), "--apply"],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertTrue(json.loads(res.stdout)["packRuntime"])
            hardened = js_file.read_text(encoding="utf-8")
            for forbidden in [
                "MELAKARTAS", "clusterTamilSyllables", "SECRET ALGORITHM COMMENT",
                "proprietary header", "Advanced-BLA", "__abla_", ".invalid", "கனகாங்கி",
            ]:
                self.assertNotIn(forbidden, hardened)

            if shutil.which("node"):
                r_node = subprocess.run(["node", str(js_file)], capture_output=True, text=True, check=True)
                self.assertEqual(r_node.stdout.strip(), "தீரசங்கராபரணம்:அ-க-ர")

            # Idempotent second run
            subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "harden-web", str(js_file), "--apply"],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(hardened, js_file.read_text(encoding="utf-8"))

    def test_web_harden_no_pack_esm_json_script_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_file = Path(tmp) / "index.html"
            html_file.write_text(
                '<!doctype html><html><body>\n'
                '<script type="application/json">{"url":"https://keep.example.com/data"}</script>\n'
                '<script type="module">\n'
                '// strip this module comment\n'
                'export const modUrl = "https://mod.example.com/v1/api";\n'
                '</script>\n'
                '<script data-src="local">\n'
                "// strip this classic comment\n"
                "function ABLA_PROTECT(k, v) { return v === undefined ? k : v; }\n"
                "const u1 = 'https://docs.google.com/forms/d/e/single123/formResponse';\n"
                'const ws1 = "wss://socket.example.com/v1/stream";\n'
                'const simpleTpl = `https://simple-template.example.com/v1/ping`;\n'
                'const u2 = ABLA_PROTECT(\'tok\', "https://unused.example/x") && ABLA_PROTECT(\'my_key\');\n'
                'const interpTpl = `https://keep-tpl.example.com/${u1.length}`;\n'
                'const re = /["\']/g;\n'
                '</script></body></html>\n',
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["ABLA_PRIVATE_SEED"] = "TestPrivateSeed_MagicSathish_2026_SecureKey_999"

            subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "harden-web", str(html_file), "--no-pack", "--apply"],
                env=env, capture_output=True, text=True, check=True,
            )
            hardened = html_file.read_text(encoding="utf-8")
            self.assertIn('{"url":"https://keep.example.com/data"}', hardened)
            self.assertIn('`https://keep-tpl.example.com/${u1.length}`', hardened)
            self.assertIn('/["\']/g', hardened)
            self.assertIn("export const modUrl", hardened)
            self.assertNotIn("strip this module comment", hardened)
            self.assertNotIn("strip this classic comment", hardened)
            self.assertNotIn("https://docs.google.com/forms/d/e/single123/formResponse", hardened)
            self.assertNotIn("wss://socket.example.com/v1/stream", hardened)
            self.assertNotIn("https://simple-template.example.com/v1/ping", hardened)
            self.assertNotIn("https://mod.example.com/v1/api", hardened)
            self.assertNotIn("my_key", hardened)
            self.assertNotIn("Advanced-BLA", hardened)

            r_ver = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "verify", str(html_file)],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(json.loads(r_ver.stdout)["status"], "PASS")

            # Restore on single-file target
            subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "restore", str(html_file)],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertIn("single123", html_file.read_text(encoding="utf-8"))

    def test_restore_rejects_path_traversal_symlink_and_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            root.mkdir()
            js_file = root / "app.js"
            js_file.write_text('const u = "https://example.com/api/v1/key";\n', encoding="utf-8")
            env = os.environ.copy()
            env["ABLA_PRIVATE_SEED"] = "TestPrivateSeed_MagicSathish_2026_SecureKey_999"
            subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "harden-web", str(root), "--apply"],
                env=env, capture_output=True, text=True, check=True,
            )

            # 1. Tamper backup file -> must abort with ERR_BACKUP_HASH_MISMATCH
            bkp_js = root / ".abla-backup/app.js"
            orig_bkp = bkp_js.read_text(encoding="utf-8")
            bkp_js.write_text("// tampered\n", encoding="utf-8")
            res_hash = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "restore", str(root)],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(res_hash.returncode, 0)
            self.assertIn("ERR_BACKUP_HASH_MISMATCH", res_hash.stderr)
            bkp_js.write_text(orig_bkp, encoding="utf-8")

            # 2. Inject traversal in created_files.json -> must abort with ERR_RESTORE_PATH_VIOLATION
            manifest = root / ".abla-backup/created_files.json"
            orig_manifest = manifest.read_text(encoding="utf-8")
            manifest.write_text('["../outside.txt"]', encoding="utf-8")
            res_trav = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "restore", str(root)],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(res_trav.returncode, 0)
            self.assertIn("ERR_RESTORE_PATH_VIOLATION", res_trav.stderr)
            manifest.write_text(orig_manifest, encoding="utf-8")

            # 3. Inject symlink in backup -> must abort with ERR_RESTORE_PATH_VIOLATION
            outside = Path(tmp) / "outside_target.txt"
            outside.write_text("keep_me", encoding="utf-8")
            sym_bkp = root / ".abla-backup/evil_link.txt"
            sym_bkp.symlink_to(outside)
            res_sym = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "restore", str(root)],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(res_sym.returncode, 0)
            self.assertIn("ERR_RESTORE_PATH_VIOLATION", res_sym.stderr)
            sym_bkp.unlink()

            # 4. Clean restore succeeds
            res_ok = subprocess.run(
                [sys.executable, str(ROOT / "advanced_bla.py"), "restore", str(root)],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(json.loads(res_ok.stdout)["status"], "RESTORED")



    def test_js_escaped_quotes_and_prepack_gate(self):
        """v1.3.1 regression: escaped quotes in JS ABLA_PROTECT decode accurately & pre-pack gate blocks survivors."""
        import shutil
        has_node = shutil.which("node") is not None
        seed = "test_seed_v131_escape_9a8b7c6d5e4f3a2b1c0d"
        js_src = (
            'const a = ABLA_PROTECT("esc1", "hello \\"secret\\" world");\n'
            "const b = ABLA_PROTECT('esc2', 'it\\'s \\\\safe\\\\ line\\nnext');\n"
            "console.log(JSON.stringify({a: a, b: b}));\n"
        )
        # Full-Pack mode
        packed, count = abla.harden_js_code(js_src, seed, "salt131a", encrypt_urls=False, pack_runtime=True)
        self.assertEqual(count, 2)
        self.assertNotIn("secret", packed)
        self.assertNotIn("ABLA_PROTECT(", packed)
        # --no-pack mode
        unpacked, count2 = abla.harden_js_code(js_src, seed, "salt131b", encrypt_urls=False, pack_runtime=False)
        self.assertEqual(count2, 2)
        self.assertNotIn("secret", unpacked)
        self.assertNotIn("ABLA_PROTECT(", unpacked)

        if has_node:
            for code in (packed, unpacked):
                res = subprocess.run(["node", "-e", code], capture_output=True, text=True, check=True)
                data = json.loads(res.stdout.strip())
                self.assertEqual(data["a"], 'hello "secret" world')
                self.assertEqual(data["b"], "it's \\safe\\ line\nnext")

        # Malformed unreplaced ABLA_PROTECT call MUST fail pre-pack gate even in Full-Pack mode
        bad_js = 'const x = ABLA_PROTECT("unterminated_key", getDynamic());\n'
        with self.assertRaises(abla.AblaError) as ctx:
            abla.harden_js_code(bad_js, seed, "salt131c", encrypt_urls=False, pack_runtime=True)
        self.assertEqual(ctx.exception.code, "ERR_VERIFY_GATE_FAILED")
        self.assertIn("PLAINTEXT_ABLA_PROTECT_SURVIVOR", ctx.exception.message)



    def test_string_literal_containing_abla_protect_not_false_positive(self):
        """v1.3.2 regression: literal text ABLA_PROTECT(...) inside JS strings/templates does not false-positive."""
        import shutil
        has_node = shutil.which("node") is not None
        seed = "test_seed_v132_token_gate_7f6e5d4c3b2a1908"
        js_src = (
            """const help1 = 'See ABLA_PROTECT("a","b") in the docs for usage.';\n"""
            'const help2 = `Docs example: ABLA_PROTECT("x", "y")`;\n'
            'const realSecret = ABLA_PROTECT("tok", "real\\"secret\\"\\nline2");\n'
            'console.log(JSON.stringify({help1: help1, help2: help2, realSecret: realSecret}));\n'
        )
        for pack_mode in (True, False):
            out_code, count = abla.harden_js_code(js_src, seed, "salt132", encrypt_urls=False, pack_runtime=pack_mode)
            self.assertEqual(count, 1)
            self.assertNotIn("real\\\"secret", out_code)
            with tempfile.TemporaryDirectory() as td:
                js_file = Path(td) / "app.js"
                js_file.write_text(out_code, encoding="utf-8")
                errs = abla.verify_directory(Path(td), seed_check=seed)
                self.assertEqual(errs, [], f"Unexpected verify errors in pack_mode={pack_mode}: {errs}")
            if has_node:
                res = subprocess.run(["node", "-e", out_code], capture_output=True, text=True, check=True)
                data = json.loads(res.stdout.strip())
                self.assertEqual(data["help1"], 'See ABLA_PROTECT("a","b") in the docs for usage.')
                self.assertEqual(data["help2"], 'Docs example: ABLA_PROTECT("x", "y")')
                self.assertEqual(data["realSecret"], 'real"secret"\nline2')


if __name__ == "__main__":
    unittest.main()
