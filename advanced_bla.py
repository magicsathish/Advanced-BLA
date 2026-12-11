#!/usr/bin/env python3
"""
Advanced-BLA (Advanced Blind LLM Agents) v1.1.0
Polymorphic Blue Defense Shield for Android (Kotlin/R8/APK) & Web (Single-HTML/JS).
Pure Python 3 Stdlib — Zero external runtime dependencies.

Author: Sathish Kumar Palanisamy (Magic Sathish)
License: MIT
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Tuple

VERSION = "1.1.0"
MIN_SEED_LEN = 32
DEMO_SEED = "ABLA_INSECURE_DEMO_SEED_DO_NOT_SHIP_IN_PRODUCTION_2026"
BACKUP_DIR = ".abla-backup"
STAGING_DIR = ".abla-hardened"
WEB_SHIELD_MARKER = "/* Advanced-BLA"


class AblaError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 1):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


def resolve_seed(allow_demo: bool = False) -> Tuple[str, bool]:
    """Enforces Kerckhoffs's Principle: hard-fails unless ABLA_PRIVATE_SEED is set."""
    env_seed = os.environ.get("ABLA_PRIVATE_SEED", "").strip()
    if env_seed:
        if len(env_seed) < MIN_SEED_LEN:
            raise AblaError(
                "ERR_WEAK_PRIVATE_SEED",
                f"ABLA_PRIVATE_SEED must be at least {MIN_SEED_LEN} characters (got {len(env_seed)}).",
                exit_code=2,
            )
        return env_seed, False

    seed_file = Path(".abla-seed")
    if seed_file.is_file():
        file_seed = seed_file.read_text(encoding="utf-8").strip()
        if len(file_seed) >= MIN_SEED_LEN:
            return file_seed, False

    if allow_demo:
        return DEMO_SEED, True

    raise AblaError(
        "ERR_MISSING_PRIVATE_SEED",
        "ABLA_PRIVATE_SEED is not set (and no valid .abla-seed found). "
        "Run `python3 advanced_bla.py init-seed` or set GitHub Secret ABLA_PRIVATE_SEED. "
        "Pass --allow-insecure-demo ONLY for local testing.",
        exit_code=2,
    )


def derive_bytes(seed: str, context: str, length: int) -> bytes:
    """Derives deterministic polymorphic bytes via HMAC-SHA256 counter mode."""
    out = bytearray()
    counter = 0
    seed_b = seed.encode("utf-8")
    ctx_b = context.encode("utf-8")
    while len(out) < length:
        mac = hmac.new(seed_b, ctx_b + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(mac)
        counter += 1
    return bytes(out[:length])


def derive_ident(seed: str, context: str, length: int = 8) -> str:
    """Derives a valid identifier [a-zA-Z][a-zA-Z0-9]* from seed + context."""
    alphabet_start = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    alphabet_rest = alphabet_start + "0123456789"
    raw = derive_bytes(seed, context, length)
    chars = [alphabet_start[raw[0] % len(alphabet_start)]]
    for b in raw[1:]:
        chars.append(alphabet_rest[b % len(alphabet_rest)])
    return "".join(chars)


def cmd_init_seed(args: argparse.Namespace) -> int:
    seed_path = Path(args.out).resolve()
    if seed_path.exists() and not args.force:
        raise AblaError("ERR_SEED_EXISTS", f"{seed_path} already exists. Use --force to overwrite.")

    gitignore = seed_path.parent / ".gitignore"
    if not gitignore.is_file():
        if not args.allow_no_gitignore:
            raise AblaError(
                "ERR_GITIGNORE_MISSING",
                f"No .gitignore found in {seed_path.parent}. Create .gitignore with '.abla-seed' first (or pass --allow-no-gitignore).",
            )
    else:
        gi_text = gitignore.read_text(encoding="utf-8")
        if ".abla-seed" not in gi_text:
            raise AblaError(
                "ERR_GITIGNORE_MISSING_ENTRY",
                f"{gitignore} does not ignore '.abla-seed'. Add '.abla-seed' to {gitignore} first.",
            )

    new_seed = secrets.token_hex(32)
    seed_path.write_text(new_seed + "\n", encoding="utf-8")
    try:
        os.chmod(seed_path, 0o600)
    except OSError:
        pass
    print(json.dumps({
        "status": "OK",
        "seedFile": str(seed_path),
        "bits": 256,
        "reminder": "NEVER commit .abla-seed. Add its value to GitHub Repository Secret ABLA_PRIVATE_SEED."
    }, indent=2))
    return 0


def generate_r8_dictionary(seed: str, build_salt: str, count: int = 2400) -> str:
    """Generates a unique, seed-derived ProGuard/R8 obfuscation dictionary."""
    seen = set()
    lines: List[str] = []
    idx = 0
    while len(lines) < count:
        token = derive_ident(seed, f"r8_dict:{build_salt}:{idx}", length=6 + (idx % 5))
        idx += 1
        if token not in seen:
            seen.add(token)
            lines.append(token)
    return "\n".join(lines) + "\n"


def build_kotlin_vault(
    package_name: str,
    seed: str,
    build_salt: str,
    secrets_map: Dict[str, str],
) -> Tuple[str, str, str, Dict[str, str]]:
    """Builds polymorphic Kotlin StringVault + ShadowState classes with 0% ART VerifyError."""
    fn_decode = derive_ident(seed, f"fn_dec:{build_salt}", 9)
    fn_pred = derive_ident(seed, f"fn_pred:{build_salt}", 9)
    shadow_cls = "AblaShadow" + derive_ident(seed, f"sh_cls:{build_salt}", 6)

    vault_methods: List[str] = []
    used_method_names = set()
    key_to_method: Dict[str, str] = {}

    for idx, (k, plain) in enumerate(secrets_map.items()):
        plain_b = plain.encode("utf-8")
        mask_a = derive_bytes(seed, f"ka:{k}:{build_salt}:{idx}", len(plain_b))
        mask_b = derive_bytes(seed, f"kb:{k}:{build_salt}:{idx}", len(plain_b))
        cipher_b = bytes(plain_b[i] ^ mask_a[i] ^ mask_b[i] for i in range(len(plain_b)))
        c_arr = ", ".join(str(b) for b in cipher_b)
        a_arr = ", ".join(str(b) for b in mask_a)
        b_arr = ", ".join(str(b) for b in mask_b)

        base_name = "get_" + re.sub(r"[^a-zA-Z0-9_]", "_", k)
        method_name = base_name
        suffix = 2
        while method_name in used_method_names:
            method_name = f"{base_name}_{suffix}"
            suffix += 1
        used_method_names.add(method_name)
        key_to_method[k] = method_name

        vault_methods.append(
            f"    fun {method_name}(): String {{\n"
            f"        val c = intArrayOf({c_arr})\n"
            f"        val a = intArrayOf({a_arr})\n"
            f"        val b = intArrayOf({b_arr})\n"
            f"        return {fn_decode}(c, a, b)\n"
            f"    }}"
        )

    vault_kt = (
        f"package {package_name}\n\n"
        f"// Auto-generated by Advanced-BLA v{VERSION} (Build Salt: {build_salt[:8]})\n"
        f"object AblaStringVault {{\n"
        f"    private fun {fn_decode}(c: IntArray, a: IntArray, b: IntArray): String {{\n"
        f"        val out = ByteArray(c.size)\n"
        f"        for (i in c.indices) {{\n"
        f"            out[i] = (c[i] xor a[i] xor b[i]).toByte()\n"
        f"        }}\n"
        f"        return String(out, Charsets.UTF_8)\n"
        f"    }}\n\n"
        + ("\n\n".join(vault_methods) if vault_methods else "    fun ping(): Boolean = true")
        + "\n}\n"
    )

    shadow_kt = (
        f"package {package_name}\n\n"
        f"// Auto-generated Shadow State Machine by Advanced-BLA v{VERSION}\n"
        f"object {shadow_cls} {{\n"
        f"    fun {fn_pred}(x: Int, y: Int): Boolean {{\n"
        f"        val sx = (x and 0x1FFF)\n"
        f"        val sy = (y and 0x1FFF)\n"
        f"        val lhs = (7 * sx * sx + 6) % 7\n"
        f"        val rhs = (sy * sy) % 7\n"
        f"        return lhs != rhs\n"
        f"    }}\n\n"
        f"    fun evaluateState(step: Int): Int {{\n"
        f"        if (!{fn_pred}(step, step + 3)) {{\n"
        f"            return step xor 0x5A5A\n"
        f"        }}\n"
        f"        return (step and 0xFF) + 1\n"
        f"    }}\n"
        f"}}\n"
    )
    return vault_kt, shadow_kt, shadow_cls, key_to_method


def detect_android_package(project_dir: Path) -> Tuple[str, Path]:
    """Finds main Kotlin/Java source root and package name."""
    for src_rel in ["app/src/main/kotlin", "app/src/main/java"]:
        src_root = project_dir / src_rel
        if src_root.is_dir():
            for kt_file in sorted(src_root.rglob("*.kt")) + sorted(src_root.rglob("*.java")):
                text = kt_file.read_text(encoding="utf-8", errors="ignore")
                m = re.search(r"^\s*package\s+([a-zA-Z0-9_.]+)", text, re.MULTILINE)
                if m:
                    pkg = m.group(1)
                    pkg_dir = src_root / Path(*pkg.split("."))
                    return pkg, pkg_dir
    raise AblaError("ERR_ANDROID_NOT_FOUND", f"No Android Kotlin/Java package found under {project_dir}")


ABLA_KT_PATTERN = re.compile(r'ABLA_PROTECT\(\s*"([^"\\]+)"\s*,\s*"([^"\\]*)"\s*\)')


def cmd_harden_android(args: argparse.Namespace) -> int:
    seed, is_demo = resolve_seed(args.allow_insecure_demo)
    project_dir = Path(args.target).resolve()
    if not project_dir.is_dir():
        raise AblaError("ERR_TARGET_MISSING", f"Directory not found: {project_dir}")

    pkg, pkg_dir = detect_android_package(project_dir)
    build_salt = secrets.token_hex(8) if not args.fixed_salt else args.fixed_salt

    secrets_map: Dict[str, str] = {}
    kt_files_with_protect: List[Path] = []
    for kt in sorted(project_dir.rglob("*.kt")):
        if STAGING_DIR in kt.parts or BACKUP_DIR in kt.parts:
            continue
        text = kt.read_text(encoding="utf-8", errors="ignore")
        matches = list(ABLA_KT_PATTERN.finditer(text))
        if matches:
            kt_files_with_protect.append(kt)
            for m in matches:
                secrets_map[m.group(1)] = m.group(2)

    if not secrets_map:
        secrets_map["telemetry_tag"] = f"ABLA_{pkg}"

    r8_dict = generate_r8_dictionary(seed, build_salt)
    proguard_rules = (
        f"# Advanced-BLA v{VERSION} R8 Hardening Rules (Build Salt: {build_salt})\n"
        "-obfuscationdictionary abla_r8_dict.txt\n"
        "-classobfuscationdictionary abla_r8_dict.txt\n"
        "-packageobfuscationdictionary abla_r8_dict.txt\n"
        "-allowaccessmodification\n"
        "-repackageclasses 'o'\n"
    )
    vault_kt, shadow_kt, shadow_cls, key_to_method = build_kotlin_vault(pkg, seed, build_salt, secrets_map)

    rel_pkg_dir = pkg_dir.relative_to(project_dir)
    shadow_filename = f"{shadow_cls}.kt"

    planned: Dict[str, str] = {
        "app/abla_r8_dict.txt": r8_dict,
        "app/proguard-abla.pro": proguard_rules,
        str(rel_pkg_dir / "AblaStringVault.kt"): vault_kt,
        str(rel_pkg_dir / shadow_filename): shadow_kt,
    }

    # Wire -include proguard-abla.pro into app/proguard-rules.pro if present
    pg_main = project_dir / "app/proguard-rules.pro"
    if pg_main.is_file():
        pg_text = pg_main.read_text(encoding="utf-8")
        if "proguard-abla.pro" not in pg_text:
            planned["app/proguard-rules.pro"] = pg_text.rstrip() + "\n-include proguard-abla.pro\n"

    # Rewrite ABLA_PROTECT("key", "value") call sites to AblaStringVault.get_<key>()
    for kt in kt_files_with_protect:
        rel_kt = str(kt.relative_to(project_dir))
        orig_text = kt.read_text(encoding="utf-8")
        new_text = ABLA_KT_PATTERN.sub(
            lambda m: f"{pkg}.AblaStringVault.{key_to_method[m.group(1)]}()",
            orig_text,
        )
        planned[rel_kt] = new_text

    if args.dry_run:
        print(json.dumps({
            "mode": "dry-run",
            "target": "android",
            "package": pkg,
            "isDemoSeed": is_demo,
            "buildSalt": build_salt,
            "protectedStringsCount": len(secrets_map),
            "plannedFiles": list(planned.keys()),
        }, indent=2))
        return 0

    # Stage into .abla-hardened/ first and run verify gate BEFORE promoting on --apply
    stage_root = project_dir / STAGING_DIR
    if stage_root.exists():
        shutil.rmtree(stage_root)
    for rel, content in planned.items():
        dest = stage_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    stage_errors = verify_directory(stage_root, seed_check=seed)
    if stage_errors:
        raise AblaError("ERR_VERIFY_GATE_FAILED", "; ".join(stage_errors), exit_code=1)

    if args.apply:
        backup_root = project_dir / BACKUP_DIR
        backup_root.mkdir(parents=True, exist_ok=True)
        created_manifest: List[str] = []
        manifest_path = backup_root / "created_files.json"
        if manifest_path.is_file():
            created_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        for rel, content in planned.items():
            dest = project_dir / rel
            if dest.exists():
                bkp = backup_root / rel
                if not bkp.exists():
                    bkp.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(dest, bkp)
            else:
                if rel not in created_manifest:
                    created_manifest.append(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        manifest_path.write_text(json.dumps(created_manifest), encoding="utf-8")

    print(json.dumps({
        "status": "APPLIED" if args.apply else "STAGED",
        "target": "android",
        "outputRoot": str(project_dir if args.apply else stage_root),
        "package": pkg,
        "isDemoSeed": is_demo,
        "protectedStringsCount": len(secrets_map),
        "verifyGate": "PASS",
        "filesWritten": list(planned.keys()),
    }, indent=2))
    return 0


def generate_honey_sourcemap(js_filename: str, seed: str, build_salt: str) -> str:
    """Generates a valid VLQ v3 honey SourceMap with decoy source names."""
    decoy_sources = [
        f"src/internal/{derive_ident(seed, f'sm:{build_salt}:{i}', 7)}.ts"
        for i in range(4)
    ]
    return json.dumps({
        "version": 3,
        "file": js_filename,
        "sourceRoot": "",
        "sources": decoy_sources,
        "names": ["__abla_guard", "verifyToken", "enclaveSeal", "telemetryDispatch"],
        "mappings": "AAAA,SAASA,EAAI,KAAK,CAAC,CAAC",
    }, indent=2)


def harden_js_code(js_text: str, seed: str, build_salt: str, encrypt_urls: bool = True) -> Tuple[str, int]:
    """
    Token-aware JS hardening:
    - Idempotent (skips if already hardened by Advanced-BLA)
    - Skips comments (// and /* */)
    - Encrypts both single- and double-quoted ABLA_PROTECT(...) and https:// URLs
    - Uses TextDecoder (with UTF-8 fallback) instead of deprecated escape()
    """
    if WEB_SHIELD_MARKER in js_text:
        return js_text, 0

    fn_dec = "__abla_" + derive_ident(seed, f"js_dec:{build_salt}", 7)
    fn_pred = "__abla_p_" + derive_ident(seed, f"js_pred:{build_salt}", 6)
    replacements = 0

    def encode_literal(s: str, idx: int) -> str:
        raw = s.encode("utf-8")
        ma = derive_bytes(seed, f"js_ma:{build_salt}:{idx}", len(raw))
        mb = derive_bytes(seed, f"js_mb:{build_salt}:{idx}", len(raw))
        c = [raw[i] ^ ma[i] ^ mb[i] for i in range(len(raw))]
        return f"{fn_dec}([{','.join(map(str, c))}],[{','.join(map(str, ma))}],[{','.join(map(str, mb))}])"

    # Scan JS preserving comments and replacing string literals safely
    out: List[str] = []
    i = 0
    n = len(js_text)
    protect_call_re = re.compile(
        r'ABLA_PROTECT\(\s*(?:(?:"[^"\\]*"|\'[^\'\\]*\')\s*,\s*)?(?:"([^"\\]+)"|\'([^\'\\]+)\')\s*\)'
    )

    while i < n:
        ch = js_text[i]
        # Line comment
        if ch == "/" and i + 1 < n and js_text[i + 1] == "/":
            nl = js_text.find("\n", i)
            end = nl if nl != -1 else n
            out.append(js_text[i:end])
            i = end
            continue
        # Block comment
        if ch == "/" and i + 1 < n and js_text[i + 1] == "*":
            end_c = js_text.find("*/", i + 2)
            end = end_c + 2 if end_c != -1 else n
            out.append(js_text[i:end])
            i = end
            continue
        # Explicit ABLA_PROTECT("...") or ABLA_PROTECT('...')
        if js_text.startswith("ABLA_PROTECT(", i):
            m = protect_call_re.match(js_text, i)
            if m:
                val = m.group(1) if m.group(1) is not None else m.group(2)
                replacements += 1
                out.append(encode_literal(val, replacements))
                i = m.end()
                continue
        # String literal ("..." or '...')
        if ch in ('"', "'"):
            quote = ch
            j = i + 1
            esc = False
            while j < n:
                c2 = js_text[j]
                if esc:
                    esc = False
                elif c2 == "\\":
                    esc = True
                elif c2 == quote:
                    break
                j += 1
            if j < n and js_text[j] == quote:
                inner = js_text[i + 1:j]
                if (
                    encrypt_urls
                    and inner.startswith("https://")
                    and len(inner) >= 16
                    and "\\" not in inner
                    and not any(x in inner for x in ["w3.org", "schemas.android.com", "xmlns"])
                ):
                    replacements += 1
                    out.append(encode_literal(inner, replacements))
                    i = j + 1
                    continue
                out.append(js_text[i:j + 1])
                i = j + 1
                continue

        out.append(ch)
        i += 1

    runtime_header = (
        f"/* Advanced-BLA v{VERSION} Web Shield */\n"
        f"function {fn_dec}(c,a,b){{var u=new Uint8Array(c.length);for(var i=0;i<c.length;i++)u[i]=c[i]^a[i]^b[i];"
        f"if(typeof TextDecoder!=='undefined')return new TextDecoder('utf-8').decode(u);"
        f"var s='';for(var j=0;j<u.length;j++)s+=String.fromCharCode(u[j]);return decodeURIComponent(escape(s));}}\n"
        f"function {fn_pred}(x,y){{x&=8191;y&=8191;return ((7*x*x+6)%7)!==((y*y)%7);}}\n"
    )
    decoy_url = f"https://canary-{derive_ident(seed, f'canary:{build_salt}', 8)}.invalid/v1/auth"
    shadow_block = f"\nif(!{fn_pred}(17,20)){{console.warn({json.dumps(decoy_url)});}}\n"
    return runtime_header + "".join(out) + shadow_block, replacements


def harden_html_scripts(html_text: str, seed: str, build_salt: str, encrypt_urls: bool = True) -> Tuple[str, int]:
    """Hardens only executable JS <script> blocks in HTML without breaking JSON/importmap or embedded strings."""
    parser = _ScriptSpanParser()
    parser.feed(html_text)
    if not parser.script_spans:
        return html_text, 0

    total = 0
    out: List[str] = []
    cursor = 0
    for start_off, end_off, body in parser.script_spans:
        out.append(html_text[cursor:start_off])
        h_body, cnt = harden_js_code(body, seed, build_salt, encrypt_urls=encrypt_urls)
        total += cnt
        out.append("\n" + h_body)
        cursor = end_off
    out.append(html_text[cursor:])
    return "".join(out), total


class _ScriptSpanParser(HTMLParser):
    """Locates exact character spans of executable inline <script> bodies."""
    JS_TYPES = {"", "text/javascript", "application/javascript", "module"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.script_spans: List[Tuple[int, int, str]] = []
        self._in_exec_script = False
        self._body_start = 0
        self._line_offsets: List[int] = []

    def feed(self, data: str) -> None:
        self._raw = data
        self._line_offsets = [0]
        for idx, ch in enumerate(data):
            if ch == "\n":
                self._line_offsets.append(idx + 1)
        super().feed(data)

    def _abs_offset(self) -> int:
        line, col = self.getpos()
        return self._line_offsets[line - 1] + col

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() == "script":
            attr_d = dict((k.lower(), (v or "").strip()) for k, v in attrs)
            has_src = "src" in attr_d
            stype = attr_d.get("type", "").lower().split(";")[0].strip()
            if not has_src and stype in self.JS_TYPES:
                start_tag_pos = self._abs_offset()
                gt_pos = self._raw.find(">", start_tag_pos)
                if gt_pos != -1:
                    self._in_exec_script = True
                    self._body_start = gt_pos + 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_exec_script:
            end_tag_pos = self._abs_offset()
            body = self._raw[self._body_start:end_tag_pos]
            if body.strip():
                self.script_spans.append((self._body_start, end_tag_pos, body))
            self._in_exec_script = False


def cmd_harden_web(args: argparse.Namespace) -> int:
    seed, is_demo = resolve_seed(args.allow_insecure_demo)
    target = Path(args.target).resolve()
    if not target.exists():
        raise AblaError("ERR_TARGET_MISSING", f"Target not found: {target}")

    files = [target] if target.is_file() else (
        sorted(target.rglob("*.html")) + sorted(target.rglob("*.js"))
    )
    files = [f for f in files if STAGING_DIR not in f.parts and BACKUP_DIR not in f.parts]
    if not files:
        raise AblaError("ERR_NO_WEB_FILES", f"No .html or .js files found in {target}")

    build_salt = secrets.token_hex(8) if not args.fixed_salt else args.fixed_salt
    if args.dry_run:
        print(json.dumps({
            "mode": "dry-run",
            "target": "web",
            "isDemoSeed": is_demo,
            "filesFound": [str(f) for f in files],
        }, indent=2))
        return 0

    root_dir = target.parent if target.is_file() else target
    stage_root = root_dir / STAGING_DIR
    if stage_root.exists():
        shutil.rmtree(stage_root)

    total_repl = 0
    planned: Dict[Path, str] = {}
    for f in files:
        rel = f.relative_to(root_dir)
        text = f.read_text(encoding="utf-8")
        if f.suffix.lower() == ".js":
            hardened, count = harden_js_code(text, seed, build_salt, encrypt_urls=not args.no_url_encrypt)
            if args.honey_sourcemap and not hardened.rstrip().endswith(".map"):
                map_name = f.name + ".map"
                hardened = hardened.rstrip() + f"\n//# sourceMappingURL={map_name}\n"
                planned[rel.with_name(map_name)] = generate_honey_sourcemap(f.name, seed, build_salt)
            total_repl += count
        else:
            hardened, count = harden_html_scripts(text, seed, build_salt, encrypt_urls=not args.no_url_encrypt)
            total_repl += count
        planned[rel] = hardened

    for rel, content in planned.items():
        dest = stage_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    stage_errors = verify_directory(stage_root, seed_check=seed)
    if stage_errors:
        raise AblaError("ERR_VERIFY_GATE_FAILED", "; ".join(stage_errors), exit_code=1)

    if args.apply:
        backup_root = root_dir / BACKUP_DIR
        backup_root.mkdir(parents=True, exist_ok=True)
        created_manifest: List[str] = []
        manifest_path = backup_root / "created_files.json"
        if manifest_path.is_file():
            created_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        for rel, content in planned.items():
            dest = root_dir / rel
            if dest.exists():
                bkp = backup_root / rel
                if not bkp.exists():
                    bkp.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(dest, bkp)
            else:
                if str(rel) not in created_manifest:
                    created_manifest.append(str(rel))
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        manifest_path.write_text(json.dumps(created_manifest), encoding="utf-8")

    print(json.dumps({
        "status": "APPLIED" if args.apply else "STAGED",
        "target": "web",
        "outputRoot": str(root_dir if args.apply else stage_root),
        "isDemoSeed": is_demo,
        "stringsEncrypted": total_repl,
        "verifyGate": "PASS",
        "filesWritten": [str(r) for r in planned.keys()],
    }, indent=2))
    return 0


def check_balanced_braces(text: str) -> bool:
    stack: List[str] = []
    pairs = {"{": "}", "(": ")", "[": "]"}
    closing = set(pairs.values())
    in_str: Optional[str] = None
    escape = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == in_str:
                in_str = None
        else:
            if ch == "/" and i + 1 < n and text[i + 1] == "/":
                nl = text.find("\n", i)
                i = nl if nl != -1 else n
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "*":
                end = text.find("*/", i + 2)
                i = end + 2 if end != -1 else n
                continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch in pairs:
                stack.append(pairs[ch])
            elif ch in closing:
                if not stack or stack.pop() != ch:
                    return False
        i += 1
    return len(stack) == 0


def verify_directory(target: Path, seed_check: Optional[str] = None) -> List[str]:
    errors: List[str] = []
    has_node = shutil.which("node") is not None
    scan_files = [target] if target.is_file() else sorted(target.rglob("*"))
    env_seed = seed_check if seed_check is not None else os.environ.get("ABLA_PRIVATE_SEED", "").strip()

    for f in scan_files:
        if not f.is_file() or BACKUP_DIR in f.parts:
            continue
        ext = f.suffix.lower()
        if ext not in {".kt", ".js", ".html"}:
            continue
        text = f.read_text(encoding="utf-8", errors="ignore")

        if env_seed and env_seed in text:
            errors.append(f"SECRET_LEAK: ABLA_PRIVATE_SEED found in {f}")
        if DEMO_SEED in text:
            errors.append(f"DEMO_SEED_LEAK: Demo seed found in {f}")
        if "ABLA_PROTECT(" in text:
            errors.append(f"PLAINTEXT_ABLA_PROTECT_SURVIVOR: Unreplaced ABLA_PROTECT in {f}")

        if ext == ".kt":
            if not check_balanced_braces(text):
                errors.append(f"KOTLIN_PARITY_FAIL: {f}")
        elif ext == ".js":
            if not check_balanced_braces(text):
                errors.append(f"JS_PARITY_FAIL: {f}")
            if has_node:
                res = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True)
                if res.returncode != 0:
                    errors.append(f"NODE_CHECK_FAIL ({f}): {res.stderr.strip()}")
        elif ext == ".html":
            parser = _ScriptSpanParser()
            try:
                parser.feed(text)
            except Exception as exc:
                errors.append(f"HTML_PARSE_FAIL ({f}): {exc}")
            for idx, (_, _, sc) in enumerate(parser.script_spans):
                if not check_balanced_braces(sc):
                    errors.append(f"HTML_SCRIPT_PARITY_FAIL ({f} script#{idx})")
                elif has_node:
                    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
                        tf.write(sc)
                        tpath = tf.name
                    res = subprocess.run(["node", "--check", tpath], capture_output=True, text=True)
                    os.unlink(tpath)
                    if res.returncode != 0:
                        errors.append(f"HTML_NODE_CHECK_FAIL ({f} script#{idx}): {res.stderr.strip()}")
    return errors


def cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    if not target.exists():
        raise AblaError("ERR_TARGET_MISSING", f"Target not found: {target}")
    errors = verify_directory(target)
    scan_files = [target] if target.is_file() else [
        f for f in target.rglob("*") if f.is_file() and BACKUP_DIR not in f.parts and f.suffix.lower() in {".kt", ".js", ".html"}
    ]
    print(json.dumps({
        "status": "PASS" if not errors else "FAIL",
        "filesChecked": len(scan_files),
        "nodeCheckAvailable": shutil.which("node") is not None,
        "errors": errors,
    }, indent=2))
    return 0 if not errors else 1


def cmd_restore(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    root = target.parent if target.is_file() else target
    backup_root = root / BACKUP_DIR
    if not backup_root.is_dir():
        raise AblaError("ERR_NO_BACKUP", f"No {BACKUP_DIR} found under {root}")

    restored = 0
    created_manifest = backup_root / "created_files.json"
    if created_manifest.is_file():
        for rel in json.loads(created_manifest.read_text(encoding="utf-8")):
            p = root / rel
            if p.exists():
                p.unlink()
                restored += 1

    for bkp in backup_root.rglob("*"):
        if not bkp.is_file() or bkp.name == "created_files.json":
            continue
        rel = bkp.relative_to(backup_root)
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(bkp, dest)
        restored += 1

    shutil.rmtree(backup_root)
    print(json.dumps({"status": "RESTORED", "itemsProcessed": restored}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="advanced_bla", description="Advanced-BLA v1.1.0 Polymorphic Blue Defense Shield")
    sub = p.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-seed", help="Generate a 256-bit CSPRNG .abla-seed file")
    p_init.add_argument("--out", default=".abla-seed")
    p_init.add_argument("--force", action="store_true")
    p_init.add_argument("--allow-no-gitignore", action="store_true")
    p_init.set_defaults(func=cmd_init_seed)

    for name, fn in [("harden-android", cmd_harden_android), ("harden-web", cmd_harden_web)]:
        sp = sub.add_parser(name)
        sp.add_argument("target", help="Project directory or file")
        sp.add_argument("--dry-run", action="store_true")
        sp.add_argument("--apply", action="store_true")
        sp.add_argument("--allow-insecure-demo", action="store_true")
        sp.add_argument("--fixed-salt", default="", help="Optional deterministic salt for testing")
        if name == "harden-web":
            sp.add_argument("--no-url-encrypt", action="store_true")
            sp.add_argument("--honey-sourcemap", action="store_true")
        sp.set_defaults(func=fn)

    p_ver = sub.add_parser("verify", help="Run Zero-Breakage & Secret-Leak Verify Gate")
    p_ver.add_argument("target")
    p_ver.set_defaults(func=cmd_verify)

    p_res = sub.add_parser("restore", help="Restore files from .abla-backup")
    p_res.add_argument("target")
    p_res.set_defaults(func=cmd_restore)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AblaError as exc:
        print(json.dumps({"status": "ERROR", "code": exc.code, "message": exc.message}, indent=2), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
