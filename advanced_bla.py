#!/usr/bin/env python3
"""
Advanced-BLA (Advanced Blind LLM Agents) v1.3.2.1
Polymorphic Blue Defense Shield for Android (Kotlin/Java/R8/APK) & Web (Single-HTML/JS).
Pure Python 3 Stdlib — Zero external runtime dependencies.

Author: Sathish Kumar Pazhanisamy (Magic Sathish)
License: MIT
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Tuple

VERSION = "1.3.2.1"
MIN_SEED_LEN = 32
DEMO_SEED = "ABLA_INSECURE_DEMO_SEED_DO_NOT_SHIP_IN_PRODUCTION_2026"
BACKUP_DIR = ".abla-backup"
STAGING_DIR = ".abla-hardened"
# Neutral zero-brand structural idempotency marker (contains no product name or version)
SHIELD_IDEMPOTENCY_MARKER = "/*_s*/"

# Matches actual call sites like ABLA_PROTECT("key", "val") or ABLA_PROTECT('val'),
# while allowing user-defined stub declarations like `fun ABLA_PROTECT(...)` or `function ABLA_PROTECT(...)`.
ABLA_PROTECT_CALL_RE = re.compile(r'ABLA_PROTECT\(\s*["\']')
# Supports escaped characters like \" and \\ inside Kotlin/Java string literals
ABLA_KT_PATTERN = re.compile(r'ABLA_PROTECT\(\s*"((?:[^"\\]|\\.)+)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)')

# Mathematically proven quadratic non-residue pairs (p, r):
# For every integer x, y: (p * x * x + r) % p == r != (y * y) % p (ALWAYS true).
OPAQUE_PREDICATE_FAMILIES: List[Tuple[int, int]] = [
    (5, 2), (5, 3),
    (7, 3), (7, 5), (7, 6),
    (11, 2), (11, 6), (11, 7), (11, 8), (11, 10),
    (13, 2), (13, 5), (13, 6), (13, 7), (13, 8), (13, 11),
]


class AblaError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 1):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


def validate_seed_quality(seed: str, source_label: str) -> None:
    """Validates seed length, character diversity, non-repetition, and Shannon entropy."""
    if len(seed) < MIN_SEED_LEN:
        raise AblaError(
            "ERR_WEAK_PRIVATE_SEED",
            f"{source_label} must be at least {MIN_SEED_LEN} characters (got {len(seed)}).",
            exit_code=2,
        )
    if len(set(seed)) < 8:
        raise AblaError(
            "ERR_WEAK_PRIVATE_SEED",
            f"{source_label} has too few unique characters ({len(set(seed))} < 8). Use `advanced-bla init-seed`.",
            exit_code=2,
        )
    for k in range(1, 5):
        unit = seed[:k]
        if seed == (unit * (len(seed) // k + 1))[:len(seed)]:
            raise AblaError(
                "ERR_WEAK_PRIVATE_SEED",
                f"{source_label} uses a trivial repeating pattern. Use `advanced-bla init-seed`.",
                exit_code=2,
            )
    counts = Counter(seed)
    n = len(seed)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())
    if entropy < 2.8:
        raise AblaError(
            "ERR_WEAK_PRIVATE_SEED",
            f"{source_label} entropy too low ({entropy:.2f} bits/char < 2.80). Use a 256-bit CSPRNG seed.",
            exit_code=2,
        )


def resolve_seed(allow_demo: bool = False, target_dir: Optional[Path] = None) -> Tuple[str, bool]:
    """Enforces Kerckhoffs's Principle: hard-fails unless ABLA_PRIVATE_SEED is set."""
    env_seed = os.environ.get("ABLA_PRIVATE_SEED", "").strip()
    if env_seed:
        validate_seed_quality(env_seed, "ABLA_PRIVATE_SEED")
        return env_seed, False

    candidates: List[Path] = []
    if target_dir is not None:
        base = target_dir.parent if target_dir.is_file() else target_dir
        candidates.append(base / ".abla-seed")
    cwd_seed = Path(".abla-seed").resolve()
    if not candidates or candidates[0].resolve() != cwd_seed:
        candidates.append(Path(".abla-seed"))

    for seed_file in candidates:
        if seed_file.is_file():
            file_seed = seed_file.read_text(encoding="utf-8").strip()
            validate_seed_quality(file_seed, str(seed_file))
            return file_seed, False

    if allow_demo:
        return DEMO_SEED, True

    raise AblaError(
        "ERR_MISSING_PRIVATE_SEED",
        "ABLA_PRIVATE_SEED is not set (and no valid .abla-seed found). "
        "Run `advanced-bla init-seed` (or `python3 advanced_bla.py init-seed`) or set GitHub Secret ABLA_PRIVATE_SEED. "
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


def derive_build_params(seed: str, build_salt: str) -> Tuple[int, int, int, int, int]:
    """Derives per-build polymorphic opaque predicate (p, r) and mixing constants (mul, add, xor_fb)."""
    b = derive_bytes(seed, f"params:{build_salt}", 6)
    p, r = OPAQUE_PREDICATE_FAMILIES[b[0] % len(OPAQUE_PREDICATE_FAMILIES)]
    mix_mul = ((b[1] % 56) * 2) + 13  # odd integer in [13, 123]
    mix_add = (b[2] % 241) + 7        # integer in [7, 247]
    xor_fb = (b[3] % 200) + 23        # fallback decoy xor constant
    return p, r, mix_mul, mix_add, xor_fb


def _unescape_java_kotlin_string(raw: str) -> str:
    """Unescapes standard Kotlin/Java string literal escapes (\\\", \\\\, \\n, \\r, \\t)."""
    def _repl(m: re.Match) -> str:
        ch = m.group(1)
        return {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "'": "'"}.get(ch, ch)
    return re.sub(r'\\([nrt"\\\'])', _repl, raw)


def _unescape_js_string(raw: str) -> str:
    r"""Unescapes standard JavaScript string literal escapes (\\, \", \', \n, \r, \t, \b, \f, \v, \0, \xHH, \uHHHH, \u{H...})."""
    simple = {
        "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v",
        "0": "\0", '"': '"', "'": "'", "\\": "\\",
    }
    def _repl(m: re.Match) -> str:
        if m.group(1) is not None:
            return chr(int(m.group(1), 16))
        if m.group(2) is not None:
            return chr(int(m.group(2), 16))
        if m.group(3) is not None:
            return chr(int(m.group(3), 16))
        ch = m.group(4)
        return simple.get(ch, ch)
    return re.sub(
        r'\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|(.))',
        _repl,
        raw,
        flags=re.DOTALL,
    )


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
    secrets_entries: List[Tuple[str, str]],
) -> Tuple[str, str, str, Dict[Tuple[str, str], str]]:
    """
    Builds polymorphic Kotlin StringVault + ShadowState classes with:
    - Zero brand banners or static comments
    - Seed-derived randomized method names (zero secret key name leakage)
    - Seed-derived opaque predicate (p, r) and rolling mixing constants (mul, add)
    """
    p_mod, r_nr, mix_mul, mix_add, xor_fb = derive_build_params(seed, build_salt)
    fn_decode = derive_ident(seed, f"fn_dec:{build_salt}", 9)
    fn_pred = derive_ident(seed, f"fn_pred:{build_salt}", 9)
    shadow_cls = "AblaShadow" + derive_ident(seed, f"sh_cls:{build_salt}", 6)

    vault_fields: List[str] = []
    vault_methods: List[str] = []
    used_method_names = set()
    pair_to_method: Dict[Tuple[str, str], str] = {}

    for idx, (k, plain) in enumerate(secrets_entries):
        plain_b = plain.encode("utf-8")
        mask_a = derive_bytes(seed, f"ka:{k}:{build_salt}:{idx}", len(plain_b))
        mask_b = derive_bytes(seed, f"kb:{k}:{build_salt}:{idx}", len(plain_b))
        cipher_b = bytes(
            plain_b[i] ^ mask_a[i] ^ mask_b[i] ^ (((i * mix_mul + mix_add) ^ (i >> 3)) & 0xFF)
            for i in range(len(plain_b))
        )
        c_arr = ", ".join(str(b) for b in cipher_b)
        a_arr = ", ".join(str(b) for b in mask_a)
        b_arr = ", ".join(str(b) for b in mask_b)

        # Randomized method name derived from seed + key + index (no get_<key> leakage)
        method_name = derive_ident(seed, f"kt_m:{k}:{build_salt}:{idx}", 8)
        suffix = 2
        while method_name in used_method_names:
            method_name = f"{method_name}{suffix}"
            suffix += 1
        used_method_names.add(method_name)
        pair_to_method[(k, plain)] = method_name

        f_c = derive_ident(seed, f"fc:{build_salt}:{idx}", 7)
        f_a = derive_ident(seed, f"fa:{build_salt}:{idx}", 7)
        f_b = derive_ident(seed, f"fb:{build_salt}:{idx}", 7)

        vault_fields.append(
            f"    private val {f_c} = intArrayOf({c_arr})\n"
            f"    private val {f_a} = intArrayOf({a_arr})\n"
            f"    private val {f_b} = intArrayOf({b_arr})"
        )
        vault_methods.append(
            f"    @JvmStatic fun {method_name}(): String = {fn_decode}({f_c}, {f_a}, {f_b})"
        )

    vault_kt = (
        f"package {package_name}\n\n"
        f"object AblaStringVault {{\n"
        + ("\n".join(vault_fields) + "\n\n" if vault_fields else "")
        + f"    private fun {fn_decode}(c: IntArray, a: IntArray, b: IntArray): String {{\n"
        f"        val out = ByteArray(c.size)\n"
        f"        for (i in c.indices) {{\n"
        f"            val kMix = {shadow_cls}.evaluateState(i)\n"
        f"            out[i] = (c[i] xor a[i] xor b[i] xor kMix).toByte()\n"
        f"        }}\n"
        f"        return String(out, Charsets.UTF_8)\n"
        f"    }}\n\n"
        + ("\n".join(vault_methods) if vault_methods else "    @JvmStatic fun ping(): Boolean = true")
        + "\n}\n"
    )

    shadow_kt = (
        f"package {package_name}\n\n"
        f"object {shadow_cls} {{\n"
        f"    fun {fn_pred}(x: Int, y: Int): Boolean {{\n"
        f"        val sx = (x and 0x1FFF)\n"
        f"        val sy = (y and 0x1FFF)\n"
        f"        val lhs = ({p_mod} * sx * sx + {r_nr}) % {p_mod}\n"
        f"        val rhs = (sy * sy) % {p_mod}\n"
        f"        return lhs != rhs\n"
        f"    }}\n\n"
        f"    fun evaluateState(step: Int): Int {{\n"
        f"        if (!{fn_pred}(step, step + 3)) {{\n"
        f"            return step xor {xor_fb}\n"
        f"        }}\n"
        f"        return ((step * {mix_mul} + {mix_add}) xor (step ushr 3)) and 0xFF\n"
        f"    }}\n"
        f"}}\n"
    )
    return vault_kt, shadow_kt, shadow_cls, pair_to_method


def check_android_r8_enabled(project_dir: Path) -> Optional[str]:
    """Checks app/build.gradle(.kts) for isMinifyEnabled = true / minifyEnabled true."""
    for rel in ["app/build.gradle.kts", "app/build.gradle"]:
        gf = project_dir / rel
        if gf.is_file():
            txt = gf.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"\b(?:isMinifyEnabled\s*=\s*true|minifyEnabled\s+true)\b", txt):
                return None
            return (
                f"{rel} does not enable R8 minification (isMinifyEnabled = true / minifyEnabled true). "
                "The generated R8 dictionary will NOT take effect in release APKs until minification is enabled."
            )
    return None


def detect_android_package(project_dir: Path) -> Tuple[str, Path]:
    """Finds main Kotlin/Java source root and package name."""
    for src_rel in ["app/src/main/kotlin", "app/src/main/java"]:
        src_root = project_dir / src_rel
        if src_root.is_dir():
            for src_file in sorted(src_root.rglob("*.kt")) + sorted(src_root.rglob("*.java")):
                text = src_file.read_text(encoding="utf-8", errors="ignore")
                m = re.search(r"^\s*package\s+([a-zA-Z0-9_.]+)", text, re.MULTILINE)
                if m:
                    pkg = m.group(1)
                    pkg_dir = src_root / Path(*pkg.split("."))
                    return pkg, pkg_dir
    raise AblaError("ERR_ANDROID_NOT_FOUND", f"No Android Kotlin/Java package found under {project_dir}")


def cmd_harden_android(args: argparse.Namespace) -> int:
    project_dir = Path(args.target).resolve()
    if not project_dir.is_dir():
        raise AblaError("ERR_TARGET_MISSING", f"Directory not found: {project_dir}")

    seed, is_demo = resolve_seed(args.allow_insecure_demo, target_dir=project_dir)
    pkg, pkg_dir = detect_android_package(project_dir)
    build_salt = secrets.token_hex(8) if not args.fixed_salt else args.fixed_salt
    r8_warning = check_android_r8_enabled(project_dir)

    seen_pairs = set()
    secrets_entries: List[Tuple[str, str]] = []
    src_files_with_protect: List[Path] = []
    for src_file in sorted(project_dir.rglob("*.kt")) + sorted(project_dir.rglob("*.java")):
        if STAGING_DIR in src_file.parts or BACKUP_DIR in src_file.parts:
            continue
        text = src_file.read_text(encoding="utf-8", errors="ignore")
        matches = list(ABLA_KT_PATTERN.finditer(text))
        if matches:
            src_files_with_protect.append(src_file)
            for m in matches:
                k_unesc = _unescape_java_kotlin_string(m.group(1))
                v_unesc = _unescape_java_kotlin_string(m.group(2))
                pair = (k_unesc, v_unesc)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    secrets_entries.append(pair)

    if not secrets_entries:
        secrets_entries.append(("telemetry_tag", f"ABLA_{pkg}"))

    r8_dict = generate_r8_dictionary(seed, build_salt)
    proguard_rules = (
        "-obfuscationdictionary abla_r8_dict.txt\n"
        "-classobfuscationdictionary abla_r8_dict.txt\n"
        "-packageobfuscationdictionary abla_r8_dict.txt\n"
        "-allowaccessmodification\n"
        "-repackageclasses 'o'\n"
    )
    vault_kt, shadow_kt, shadow_cls, pair_to_method = build_kotlin_vault(pkg, seed, build_salt, secrets_entries)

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

    # Rewrite ABLA_PROTECT("key", "value") call sites to AblaStringVault.<randomMethod>()
    for src_file in src_files_with_protect:
        rel_src = str(src_file.relative_to(project_dir))
        orig_text = src_file.read_text(encoding="utf-8")
        new_text = ABLA_KT_PATTERN.sub(
            lambda m: f"{pkg}.AblaStringVault.{pair_to_method[(_unescape_java_kotlin_string(m.group(1)), _unescape_java_kotlin_string(m.group(2)))]}()",
            orig_text,
        )
        planned[rel_src] = new_text

    if args.dry_run:
        out_obj = {
            "mode": "dry-run",
            "target": "android",
            "package": pkg,
            "isDemoSeed": is_demo,
            "buildSalt": build_salt,
            "protectedStringsCount": len(secrets_entries),
            "plannedFiles": list(planned.keys()),
        }
        if r8_warning:
            out_obj["r8MinifyWarning"] = r8_warning
        print(json.dumps(out_obj, indent=2))
        return 0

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
        hashes_path = backup_root / "backup_hashes.json"
        backup_hashes: Dict[str, str] = {}
        if hashes_path.is_file():
            backup_hashes = json.loads(hashes_path.read_text(encoding="utf-8"))

        if pkg_dir.is_dir():
            for old_shadow in pkg_dir.glob("AblaShadow*.kt"):
                if old_shadow.name != shadow_filename:
                    old_shadow.unlink()
                    old_rel = str(old_shadow.relative_to(project_dir))
                    if old_rel in created_manifest:
                        created_manifest.remove(old_rel)

        for rel, content in planned.items():
            dest = project_dir / rel
            if dest.exists() and rel not in created_manifest:
                bkp = backup_root / rel
                if not bkp.exists():
                    bkp.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(dest, bkp)
                    backup_hashes[rel] = hashlib.sha256(dest.read_bytes()).hexdigest()
            else:
                if rel not in created_manifest:
                    created_manifest.append(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        manifest_path.write_text(json.dumps(created_manifest), encoding="utf-8")
        hashes_path.write_text(json.dumps(backup_hashes, indent=2), encoding="utf-8")

    res_obj = {
        "status": "APPLIED" if args.apply else "STAGED",
        "target": "android",
        "outputRoot": str(project_dir if args.apply else stage_root),
        "package": pkg,
        "isDemoSeed": is_demo,
        "protectedStringsCount": len(secrets_entries),
        "verifyGate": "PASS",
        "filesWritten": list(planned.keys()),
    }
    if r8_warning:
        res_obj["r8MinifyWarning"] = r8_warning
    print(json.dumps(res_obj, indent=2))
    return 0


def generate_honey_sourcemap(js_filename: str, seed: str, build_salt: str) -> str:
    """Generates a valid VLQ v3 honey SourceMap with seed-derived decoy source names."""
    decoy_sources = [
        f"src/core/{derive_ident(seed, f'sm:{build_salt}:{i}', 7)}.ts"
        for i in range(4)
    ]
    decoy_names = [derive_ident(seed, f"smn:{build_salt}:{i}", 8) for i in range(4)]
    return json.dumps({
        "version": 3,
        "file": js_filename,
        "sourceRoot": "",
        "sources": decoy_sources,
        "names": decoy_names,
        "mappings": "AAAA,SAASA,EAAI,KAAK,CAAC,CAAC",
    }, indent=2)


def _is_regex_start(text: str, slash_idx: int) -> bool:
    """Heuristic to distinguish JS regex literal /.../ from division operator."""
    k = slash_idx - 1
    while k >= 0 and text[k] in " \t\r":
        k -= 1
    if k < 0:
        return True
    prev = text[k]
    if prev in "(=[,!&|?:;{}\n":
        return True
    if prev.isalpha() or prev == "_":
        word_start = k
        while word_start > 0 and (text[word_start - 1].isalnum() or text[word_start - 1] == "_"):
            word_start -= 1
        word = text[word_start:k + 1]
        if word in {"return", "throw", "case", "typeof", "void", "delete", "in", "of", "yield", "await"}:
            return True
    return False


def _scan_regex_end(text: str, slash_idx: int) -> int:
    """Returns index right after closing /flags of a JS regex literal."""
    j = slash_idx + 1
    n = len(text)
    in_class = False
    esc = False
    while j < n:
        c = text[j]
        if esc:
            esc = False
        elif c == "\\":
            esc = True
        elif c == "[":
            in_class = True
        elif c == "]" and in_class:
            in_class = False
        elif c == "/" and not in_class:
            j += 1
            while j < n and text[j].isalpha():
                j += 1
            return j
        elif c == "\n":
            return slash_idx + 1
        j += 1
    return n


def _scan_template_literal_end(text: str, tick_idx: int) -> int:
    """Scans a JS template literal `...${...}...` to the matching closing backtick."""
    j = tick_idx + 1
    n = len(text)
    esc = False
    while j < n:
        c = text[j]
        if esc:
            esc = False
        elif c == "\\":
            esc = True
        elif c == "`":
            return j + 1
        elif c == "$" and j + 1 < n and text[j + 1] == "{":
            depth = 1
            j += 2
            while j < n and depth > 0:
                c2 = text[j]
                if c2 in ('"', "'"):
                    q = c2
                    j += 1
                    e2 = False
                    while j < n:
                        if e2:
                            e2 = False
                        elif text[j] == "\\":
                            e2 = True
                        elif text[j] == q:
                            break
                        j += 1
                elif c2 == "`":
                    j = _scan_template_literal_end(text, j)
                    continue
                elif c2 == "{":
                    depth += 1
                elif c2 == "}":
                    depth -= 1
                j += 1
            continue
        j += 1
    return n


def strip_js_comments_and_minify(js_text: str) -> str:
    """
    Token-aware JS comment stripper & safe whitespace minifier:
    - Removes all // and /* */ comments (preserving newlines for ASI safety)
    - Preserves string literals, regex literals, and template literals verbatim
    - Strips leading/trailing line indentation and blank lines outside template literals
    """
    out: List[str] = []
    i = 0
    n = len(js_text)
    while i < n:
        ch = js_text[i]
        # Line comment -> drop comment, keep newline
        if ch == "/" and i + 1 < n and js_text[i + 1] == "/":
            nl = js_text.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        # Block comment -> preserve newline if multiline, else space
        if ch == "/" and i + 1 < n and js_text[i + 1] == "*":
            end_c = js_text.find("*/", i + 2)
            block = js_text[i:end_c + 2] if end_c != -1 else js_text[i:]
            out.append("\n" if "\n" in block else " ")
            i = end_c + 2 if end_c != -1 else n
            continue
        # Regex literal
        if ch == "/" and _is_regex_start(js_text, i):
            end_r = _scan_regex_end(js_text, i)
            out.append(js_text[i:end_r])
            i = end_r
            continue
        # Template literal (keep internal whitespace verbatim)
        if ch == "`":
            end_t = _scan_template_literal_end(js_text, i)
            out.append(js_text[i:end_t])
            i = end_t
            continue
        # String literal
        if ch in ('"', "'"):
            q = ch
            j = i + 1
            esc = False
            while j < n:
                c2 = js_text[j]
                if esc:
                    esc = False
                elif c2 == "\\":
                    esc = True
                elif c2 == q:
                    break
                j += 1
            end_s = j + 1 if j < n else n
            out.append(js_text[i:end_s])
            i = end_s
            continue
        out.append(ch)
        i += 1

    # Strip blank lines and outer indentation safely (skipping lines inside multiline template literals)
    joined = "".join(out)
    res_lines: List[str] = []
    in_tpl = False
    for raw_line in joined.splitlines():
        if in_tpl:
            res_lines.append(raw_line)
        else:
            stripped = raw_line.strip()
            if stripped:
                res_lines.append(stripped)
        # Track unescaped backticks outside quotes to detect multiline template spans
        esc = False
        q_open: Optional[str] = None
        for c in raw_line:
            if esc:
                esc = False
                continue
            if c == "\\":
                esc = True
                continue
            if q_open:
                if c == q_open:
                    q_open = None
            elif not in_tpl and c in ('"', "'"):
                q_open = c
            elif c == "`":
                in_tpl = not in_tpl
    return "\n".join(res_lines)


def pack_js_runtime(js_text: str, seed: str, build_salt: str) -> str:
    """
    Encrypts the entire JS block into a polymorphic, zero-fingerprint,
    UTF-8-safe XOR-packed runtime loader executed in global scope via indirect eval (0, eval).
    Hides 100% of function names, algorithms, datasets, and comments from view-source / curl / LLMs.
    """
    p_mod, r_nr, mix_mul, mix_add, xor_fb = derive_build_params(seed, build_salt)
    raw = js_text.encode("utf-8")
    key_len = 32
    k_a = derive_bytes(seed, f"pk_a:{build_salt}", key_len)
    k_b = derive_bytes(seed, f"pk_b:{build_salt}", key_len)
    enc = bytes(
        raw[i] ^ k_a[i % key_len] ^ k_b[i % key_len] ^ (((i * mix_mul + mix_add) ^ (i >> 3)) & 0xFF)
        for i in range(len(raw))
    )
    b64 = base64.b64encode(enc).decode("ascii")
    # Split payload into 4 chunks so it is never a single obvious blob
    chunk_size = max(64, (len(b64) + 3) // 4)
    chunks = [b64[idx:idx + chunk_size] for idx in range(0, len(b64), chunk_size)]
    chunks_js = ",".join(json.dumps(c) for c in chunks)
    ka_js = ",".join(str(b) for b in k_a)
    kb_js = ",".join(str(b) for b in k_b)

    v_p = derive_ident(seed, f"pk_p:{build_salt}", 6)
    v_a = derive_ident(seed, f"pk_ka:{build_salt}", 6)
    v_b = derive_ident(seed, f"pk_kb:{build_salt}", 6)
    v_s = derive_ident(seed, f"pk_s:{build_salt}", 6)
    v_u = derive_ident(seed, f"pk_u:{build_salt}", 6)
    v_d = derive_ident(seed, f"pk_d:{build_salt}", 6)
    v_r = derive_ident(seed, f"pk_r:{build_salt}", 6)

    loader = (
        f"{SHIELD_IDEMPOTENCY_MARKER}(function(){{"
        f"function {v_p}(x,y){{x&=8191;y&=8191;return(({p_mod}*x*x+{r_nr})%{p_mod})!==((y*y)%{p_mod});}}"
        f"var {v_a}=[{ka_js}],{v_b}=[{kb_js}];"
        f"var {v_s}=[{chunks_js}].join('');"
        f"var {v_r}=(typeof atob==='function')?atob({v_s}):Buffer.from({v_s},'base64').toString('binary');"
        f"var {v_u}=new Uint8Array({v_r}.length);"
        f"for(var i=0;i<{v_r}.length;i++){{"
        f"var m={v_p}(i,i+3)?(((i*{mix_mul}+{mix_add})^(i>>>3))&255):(i^{xor_fb});"
        f"{v_u}[i]={v_r}.charCodeAt(i)^{v_a}[i%{key_len}]^{v_b}[i%{key_len}]^m;}}"
        f"var {v_d}=(typeof TextDecoder!=='undefined')?new TextDecoder('utf-8').decode({v_u}):"
        f"(function(b){{var t='';for(var j=0;j<b.length;j++)t+=String.fromCharCode(b[j]);return decodeURIComponent(escape(t));}})({v_u});"
        f"(0,eval)({v_d});"
        f"}})();"
    )
    return loader


def harden_js_code(
    js_text: str,
    seed: str,
    build_salt: str,
    encrypt_urls: bool = True,
    pack_runtime: bool = True,
) -> Tuple[str, int]:
    """
    Token-aware JS hardening (v1.3.2.1):
    - Idempotent via neutral marker (zero brand banner in output)
    - Strips ALL // and /* */ comments & minifies whitespace
    - Encrypts single/double/template ABLA_PROTECT(...) and https:// / wss:// URLs with seed-derived dynamic math
    - Full-Packs the entire JS block into a polymorphic UTF-8-safe XOR runtime loader (unless pack_runtime=False)
    """
    if SHIELD_IDEMPOTENCY_MARKER in js_text or "/* Advanced-BLA" in js_text:
        return js_text, 0

    p_mod, r_nr, mix_mul, mix_add, xor_fb = derive_build_params(seed, build_salt)
    fn_dec = derive_ident(seed, f"js_dec:{build_salt}", 8)
    fn_pred = derive_ident(seed, f"js_pred:{build_salt}", 7)
    replacements = 0

    def encode_literal(s: str, idx: int) -> str:
        raw = s.encode("utf-8")
        ma = derive_bytes(seed, f"js_ma:{build_salt}:{idx}", len(raw))
        mb = derive_bytes(seed, f"js_mb:{build_salt}:{idx}", len(raw))
        c = [raw[i] ^ ma[i] ^ mb[i] ^ (((i * mix_mul + mix_add) ^ (i >> 3)) & 0xFF) for i in range(len(raw))]
        return f"{fn_dec}([{','.join(map(str, c))}],[{','.join(map(str, ma))}],[{','.join(map(str, mb))}])"

    # Phase 1: Strip comments & safe-minify first so zero comments survive
    cleaned = strip_js_comments_and_minify(js_text)

    out: List[str] = []
    unresolved_protect = False
    i = 0
    n = len(cleaned)
    protect_call_re = re.compile(
        r'ABLA_PROTECT\(\s*(?:(?:"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')\s*,\s*)?(?:"((?:[^"\\]|\\.)+)"|\'((?:[^\'\\]|\\.)+)\')\s*\)'
    )

    while i < n:
        ch = cleaned[i]
        if ch == "/" and _is_regex_start(cleaned, i):
            end_r = _scan_regex_end(cleaned, i)
            out.append(cleaned[i:end_r])
            i = end_r
            continue
        if ch == "`":
            end_t = _scan_template_literal_end(cleaned, i)
            inner_tpl = cleaned[i + 1:end_t - 1]
            if (
                encrypt_urls
                and "${" not in inner_tpl
                and "\n" not in inner_tpl
                and "\r" not in inner_tpl
                and "\\" not in inner_tpl
                and inner_tpl.startswith(("https://", "wss://"))
                and len(inner_tpl) >= 12
                and not any(x in inner_tpl for x in ["w3.org", "schemas.android.com", "xmlns"])
            ):
                replacements += 1
                out.append(encode_literal(inner_tpl, replacements))
                i = end_t
                continue
            out.append(cleaned[i:end_t])
            i = end_t
            continue
        if cleaned.startswith("ABLA_PROTECT(", i) and not _is_abla_protect_decl_or_member(cleaned, i):
            m = protect_call_re.match(cleaned, i)
            if m:
                raw_val = m.group(1) if m.group(1) is not None else m.group(2)
                val = _unescape_js_string(raw_val)
                replacements += 1
                out.append(encode_literal(val, replacements))
                i = m.end()
                continue
            unresolved_protect = True
        if ch in ('"', "'"):
            quote = ch
            j = i + 1
            esc = False
            while j < n:
                c2 = cleaned[j]
                if esc:
                    esc = False
                elif c2 == "\\":
                    esc = True
                elif c2 == quote:
                    break
                j += 1
            if j < n and cleaned[j] == quote:
                inner = cleaned[i + 1:j]
                if (
                    encrypt_urls
                    and inner.startswith(("https://", "wss://"))
                    and len(inner) >= 12
                    and "\\" not in inner
                    and not any(x in inner for x in ["w3.org", "schemas.android.com", "xmlns"])
                ):
                    replacements += 1
                    out.append(encode_literal(inner, replacements))
                    i = j + 1
                    continue
                out.append(cleaned[i:j + 1])
                i = j + 1
                continue

        out.append(ch)
        i += 1

    body_code = "".join(out)
    # Only emit string-vault runtime header if at least one string/URL was encrypted
    if replacements > 0:
        runtime_header = (
            f"function {fn_pred}(x,y){{x&=8191;y&=8191;return(({p_mod}*x*x+{r_nr})%{p_mod})!==((y*y)%{p_mod});}}\n"
            f"function {fn_dec}(c,a,b){{var u=new Uint8Array(c.length);for(var i=0;i<c.length;i++){{"
            f"var m={fn_pred}(i,i+3)?(((i*{mix_mul}+{mix_add})^(i>>>3))&255):(i^{xor_fb});"
            f"u[i]=c[i]^a[i]^b[i]^m;}}"
            f"if(typeof TextDecoder!=='undefined')return new TextDecoder('utf-8').decode(u);"
            f"var s='';for(var j=0;j<u.length;j++)s+=String.fromCharCode(u[j]);return decodeURIComponent(escape(s));}}\n"
        )
        assembled = runtime_header + body_code
    else:
        assembled = body_code

    if unresolved_protect:
        raise AblaError(
            "ERR_VERIFY_GATE_FAILED",
            "PLAINTEXT_ABLA_PROTECT_SURVIVOR: Unreplaced ABLA_PROTECT call in pre-pack JS payload",
            exit_code=1,
        )

    if pack_runtime:
        return pack_js_runtime(assembled, seed, build_salt), replacements

    return f"{SHIELD_IDEMPOTENCY_MARKER}\n{assembled}\n", replacements


def harden_html_scripts(
    html_text: str,
    seed: str,
    build_salt: str,
    encrypt_urls: bool = True,
    pack_runtime: bool = True,
) -> Tuple[str, int]:
    """Hardens executable inline JS <script> blocks in HTML (packing classic scripts; preserving ES module syntax)."""
    parser = _ScriptSpanParser()
    parser.feed(html_text)
    if not parser.script_spans:
        return html_text, 0

    total = 0
    out: List[str] = []
    cursor = 0
    for idx, (start_off, end_off, body, is_module) in enumerate(parser.script_spans):
        out.append(html_text[cursor:start_off])
        # ES modules (import/export) cannot run inside indirect eval; keep module-safe hardening
        h_body, cnt = harden_js_code(
            body,
            seed,
            f"{build_salt}:s{idx}",
            encrypt_urls=encrypt_urls,
            pack_runtime=(pack_runtime and not is_module),
        )
        total += cnt
        out.append("\n" + h_body + "\n")
        cursor = end_off
    out.append(html_text[cursor:])
    return "".join(out), total


class _ScriptSpanParser(HTMLParser):
    """Locates exact character spans of executable inline <script> bodies and tracks ES module type."""
    JS_TYPES = {"", "text/javascript", "application/javascript", "module"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.script_spans: List[Tuple[int, int, str, bool]] = []
        self._in_exec_script = False
        self._is_module = False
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
                    self._is_module = (stype == "module")
                    self._body_start = gt_pos + 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_exec_script:
            end_tag_pos = self._abs_offset()
            body = self._raw[self._body_start:end_tag_pos]
            if body.strip():
                self.script_spans.append((self._body_start, end_tag_pos, body, self._is_module))
            self._in_exec_script = False
            self._is_module = False


def cmd_harden_web(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    if not target.exists():
        raise AblaError("ERR_TARGET_MISSING", f"Target not found: {target}")

    seed, is_demo = resolve_seed(args.allow_insecure_demo, target_dir=target)

    files = [target] if target.is_file() else (
        sorted(target.rglob("*.html")) + sorted(target.rglob("*.js"))
    )
    files = [f for f in files if STAGING_DIR not in f.parts and BACKUP_DIR not in f.parts]
    if not files:
        raise AblaError("ERR_NO_WEB_FILES", f"No .html or .js files found in {target}")

    build_salt = secrets.token_hex(8) if not args.fixed_salt else args.fixed_salt
    pack_runtime = not getattr(args, "no_pack", False)

    if args.dry_run:
        print(json.dumps({
            "mode": "dry-run",
            "target": "web",
            "isDemoSeed": is_demo,
            "packRuntime": pack_runtime,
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
            # Auto-detect ES module syntax in standalone .js files so import/export never breaks
            is_esm_js = bool(re.search(r"^\s*(?:import|export)\s+", text, re.MULTILINE))
            hardened, count = harden_js_code(
                text,
                seed,
                build_salt,
                encrypt_urls=not args.no_url_encrypt,
                pack_runtime=(pack_runtime and not is_esm_js),
            )
            if args.honey_sourcemap and not hardened.rstrip().endswith(".map"):
                map_name = f.name + ".map"
                hardened = hardened.rstrip() + f"\n//# sourceMappingURL={map_name}\n"
                planned[rel.with_name(map_name)] = generate_honey_sourcemap(f.name, seed, build_salt)
            total_repl += count
        else:
            hardened, count = harden_html_scripts(
                text,
                seed,
                build_salt,
                encrypt_urls=not args.no_url_encrypt,
                pack_runtime=pack_runtime,
            )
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
        hashes_path = backup_root / "backup_hashes.json"
        backup_hashes: Dict[str, str] = {}
        if hashes_path.is_file():
            backup_hashes = json.loads(hashes_path.read_text(encoding="utf-8"))

        for rel, content in planned.items():
            rel_key = rel.as_posix()
            dest = root_dir / rel
            if dest.exists() and rel_key not in created_manifest and str(rel) not in created_manifest:
                bkp = backup_root / rel
                if not bkp.exists():
                    bkp.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(dest, bkp)
                    backup_hashes[rel_key] = hashlib.sha256(dest.read_bytes()).hexdigest()
            else:
                if rel_key not in created_manifest:
                    created_manifest.append(rel_key)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        manifest_path.write_text(json.dumps(created_manifest), encoding="utf-8")
        hashes_path.write_text(json.dumps(backup_hashes, indent=2), encoding="utf-8")

    print(json.dumps({
        "status": "APPLIED" if args.apply else "STAGED",
        "target": "web",
        "outputRoot": str(root_dir if args.apply else stage_root),
        "isDemoSeed": is_demo,
        "packRuntime": pack_runtime,
        "stringsEncrypted": total_repl,
        "verifyGate": "PASS",
        "filesWritten": [str(r) for r in planned.keys()],
    }, indent=2))
    return 0


def check_balanced_braces(text: str, is_js: bool = False) -> bool:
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
            if is_js and ch == "/" and _is_regex_start(text, i):
                i = _scan_regex_end(text, i)
                continue
            if is_js and ch == "`":
                i = _scan_template_literal_end(text, i)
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


def _is_abla_protect_decl_or_member(text: str, idx: int) -> bool:
    """Returns True if ABLA_PROTECT( at idx is part of a longer identifier, property access, or stub declaration."""
    if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] in ("_", "$", ".")):
        return True
    prefix = text[max(0, idx - 24):idx].rstrip()
    if re.search(r'(?:^|[^A-Za-z0-9_$])(?:function|fun)$', prefix):
        return True
    return False


def _has_unresolved_abla_protect_call(text: str, is_js: bool = False) -> bool:
    """Token-aware scanner for unresolved ABLA_PROTECT(...) calls outside strings, comments, regexes, and templates."""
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
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = nl if nl != -1 else n
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = end + 2 if end != -1 else n
            continue
        if is_js and ch == "/" and _is_regex_start(text, i):
            i = _scan_regex_end(text, i)
            continue
        if is_js and ch == "`":
            i = _scan_template_literal_end(text, i)
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if text.startswith("ABLA_PROTECT(", i) and not _is_abla_protect_decl_or_member(text, i):
            return True
        i += 1
    return False


def _node_syntax_check(js_code: str, is_module: bool = False) -> Optional[str]:
    """Runs Node.js syntax check supporting both classic JS and ES modules."""
    if is_module:
        res = subprocess.run(
            ["node", "--input-type=module", "--check"],
            input=js_code,
            capture_output=True,
            text=True,
        )
        return None if res.returncode == 0 else res.stderr.strip()
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
        tf.write(js_code)
        tpath = tf.name
    try:
        res = subprocess.run(["node", "--check", tpath], capture_output=True, text=True)
        return None if res.returncode == 0 else res.stderr.strip()
    finally:
        if os.path.exists(tpath):
            os.unlink(tpath)


def verify_directory(target: Path, seed_check: Optional[str] = None) -> List[str]:
    errors: List[str] = []
    has_node = shutil.which("node") is not None
    scan_files = [target] if target.is_file() else sorted(target.rglob("*"))
    env_seed = seed_check if seed_check is not None else os.environ.get("ABLA_PRIVATE_SEED", "").strip()

    for f in scan_files:
        if not f.is_file() or BACKUP_DIR in f.parts:
            continue
        ext = f.suffix.lower()
        if ext not in {".kt", ".java", ".js", ".html"}:
            continue
        text = f.read_text(encoding="utf-8", errors="ignore")

        if env_seed and env_seed in text:
            errors.append(f"SECRET_LEAK: ABLA_PRIVATE_SEED found in {f}")
        if DEMO_SEED in text:
            errors.append(f"DEMO_SEED_LEAK: Demo seed found in {f}")
        if ext in {".kt", ".java"}:
            if _has_unresolved_abla_protect_call(text, is_js=False):
                errors.append(f"PLAINTEXT_ABLA_PROTECT_SURVIVOR: Unreplaced ABLA_PROTECT call in {f}")
            if not check_balanced_braces(text, is_js=False):
                errors.append(f"ANDROID_PARITY_FAIL: {f}")
        elif ext == ".js":
            if _has_unresolved_abla_protect_call(text, is_js=True):
                errors.append(f"PLAINTEXT_ABLA_PROTECT_SURVIVOR: Unreplaced ABLA_PROTECT call in {f}")
            if not check_balanced_braces(text, is_js=True):
                errors.append(f"JS_PARITY_FAIL: {f}")
            elif has_node:
                is_esm = bool(re.search(r"^\s*(?:import|export)\s+", text, re.MULTILINE))
                err = _node_syntax_check(text, is_module=is_esm)
                if err:
                    errors.append(f"NODE_CHECK_FAIL ({f}): {err}")
        elif ext == ".html":
            parser = _ScriptSpanParser()
            try:
                parser.feed(text)
            except Exception as exc:
                errors.append(f"HTML_PARSE_FAIL ({f}): {exc}")
            for idx, (_, _, sc, is_mod) in enumerate(parser.script_spans):
                if _has_unresolved_abla_protect_call(sc, is_js=True):
                    errors.append(f"PLAINTEXT_ABLA_PROTECT_SURVIVOR: Unreplaced ABLA_PROTECT call in {f} script#{idx}")
                if not check_balanced_braces(sc, is_js=True):
                    errors.append(f"HTML_SCRIPT_PARITY_FAIL ({f} script#{idx})")
                elif has_node:
                    err = _node_syntax_check(sc, is_module=is_mod)
                    if err:
                        errors.append(f"HTML_NODE_CHECK_FAIL ({f} script#{idx}): {err}")
    return errors


def cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    if not target.exists():
        raise AblaError("ERR_TARGET_MISSING", f"Target not found: {target}")
    errors = verify_directory(target)
    scan_files = [target] if target.is_file() else [
        f for f in target.rglob("*") if f.is_file() and BACKUP_DIR not in f.parts and f.suffix.lower() in {".kt", ".java", ".js", ".html"}
    ]
    has_node = shutil.which("node") is not None
    print(json.dumps({
        "status": "PASS" if not errors else "FAIL",
        "filesChecked": len(scan_files),
        "nodeCheckAvailable": has_node,
        "syntaxEngine": "node --check (classic + ESM) + brace-parity" if has_node else "brace-parity-only (node not found)",
        "errors": errors,
    }, indent=2))
    return 0 if not errors else 1


def _safe_resolve_under_root(root_resolved: Path, rel_str: str) -> Path:
    """Rejects absolute paths, '..' traversal, symlinks, and escapes outside root."""
    if not rel_str or not isinstance(rel_str, str):
        raise AblaError("ERR_RESTORE_PATH_VIOLATION", f"Invalid empty restore path: {rel_str!r}")
    rel_path = Path(rel_str)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        raise AblaError("ERR_RESTORE_PATH_VIOLATION", f"Unsafe restore path rejected: {rel_str}")
    cur = root_resolved
    for part in rel_path.parts:
        cur = cur / part
        if cur.is_symlink():
            raise AblaError("ERR_RESTORE_PATH_VIOLATION", f"Symlink path rejected during restore: {cur}")
    resolved = cur.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise AblaError("ERR_RESTORE_PATH_VIOLATION", f"Path escapes project root: {rel_str}")
    return resolved


def cmd_restore(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    root = target.parent if target.is_file() else target
    root_resolved = root.resolve()
    backup_root = root_resolved / BACKUP_DIR
    if not backup_root.is_dir() or backup_root.is_symlink():
        raise AblaError("ERR_NO_BACKUP", f"No valid {BACKUP_DIR} found under {root_resolved}")

    created_targets: List[Path] = []
    created_manifest = backup_root / "created_files.json"
    if created_manifest.is_file():
        manifest_list = json.loads(created_manifest.read_text(encoding="utf-8"))
        for rel in manifest_list:
            created_targets.append(_safe_resolve_under_root(root_resolved, rel))

    hashes_path = backup_root / "backup_hashes.json"
    backup_hashes: Optional[Dict[str, str]] = None
    if hashes_path.is_file():
        backup_hashes = json.loads(hashes_path.read_text(encoding="utf-8"))

    restore_pairs: List[Tuple[Path, Path]] = []
    for bkp in sorted(backup_root.rglob("*")):
        if bkp.is_symlink():
            raise AblaError("ERR_RESTORE_PATH_VIOLATION", f"Symlink found inside backup: {bkp}")
        if not bkp.is_file() or bkp.name in {"created_files.json", "backup_hashes.json"}:
            continue
        rel = bkp.relative_to(backup_root)
        rel_posix = rel.as_posix()
        dest = _safe_resolve_under_root(root_resolved, rel_posix)
        if backup_hashes is not None:
            expected_hash = backup_hashes.get(rel_posix) or backup_hashes.get(str(rel))
            if not expected_hash:
                raise AblaError("ERR_BACKUP_HASH_MISMATCH", f"Missing SHA-256 manifest entry for backup file: {rel_posix}")
            actual_hash = hashlib.sha256(bkp.read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                raise AblaError(
                    "ERR_BACKUP_HASH_MISMATCH",
                    f"Backup integrity check failed for {rel_posix} (expected {expected_hash[:12]}..., got {actual_hash[:12]}...). Restore aborted.",
                )
        restore_pairs.append((bkp, dest))

    restored = 0
    for p in created_targets:
        if p.exists():
            p.unlink()
            restored += 1

    for bkp, dest in restore_pairs:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(bkp, dest)
        restored += 1

    shutil.rmtree(backup_root)
    stage_root = root_resolved / STAGING_DIR
    if stage_root.exists():
        shutil.rmtree(stage_root)

    print(json.dumps({
        "status": "RESTORED",
        "sha256Verified": backup_hashes is not None,
        "itemsProcessed": restored,
    }, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="advanced-bla", description=f"Advanced-BLA v{VERSION} Polymorphic Blue Defense Shield")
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
            sp.add_argument("--no-pack", action="store_true", help="Disable full XOR runtime packing (for strict-CSP environments)")
            sp.add_argument("--honey-sourcemap", action="store_true")
        sp.set_defaults(func=fn)

    p_ver = sub.add_parser("verify", help="Run Zero-Breakage & Secret-Leak Verify Gate")
    p_ver.add_argument("target")
    p_ver.set_defaults(func=cmd_verify)

    p_res = sub.add_parser("restore", help="Restore files from .abla-backup")
    p_res.add_argument("target")
    p_res.set_defaults(func=cmd_restore)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except AblaError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
