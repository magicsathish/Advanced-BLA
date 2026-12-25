#!/usr/bin/env python3
"""
Advanced-BLA v1.3.2.1 — Multi-Seed Automated Anti-Strip & Runtime Equivalence Benchmark
Measures:
1. R8 dictionary & identifier divergence across 3 fresh CSPRNG 256-bit seeds and vs DEMO_SEED.
2. Full-Pack JS algorithm, comment, URL, and brand-fingerprint elimination.
3. Hardened JS runtime stdout equivalence under Node.js (including UTF-8 Tamil text).
4. Kotlin Android Vault plaintext & key-name elimination + dynamic shadow entanglement.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time

import advanced_bla as abla


def run_benchmark() -> dict:
    t0 = time.perf_counter()
    seeds_private = [secrets.token_hex(32) for _ in range(3)]
    seed_primary = seeds_private[0]
    seed_attacker = abla.DEMO_SEED

    # 1. Multi-Seed R8 Dictionary Divergence (2400 tokens per seed)
    dicts = [set(abla.generate_r8_dictionary(s, "salt_v1", count=2400).splitlines()) for s in seeds_private]
    d_attk = set(abla.generate_r8_dictionary(seed_attacker, "salt_v1", count=2400).splitlines())
    max_overlap_vs_public = max(len(d & d_attk) for d in dicts)
    max_pairwise_overlap = max(
        len(dicts[i] & dicts[j]) for i in range(len(dicts)) for j in range(i + 1, len(dicts))
    )

    # 2. Identifier Divergence
    id_priv = {
        abla.derive_ident(seed_primary, "js_dec:salt_v1", 8),
        abla.derive_ident(seed_primary, "fn_pred:salt_v1", 9),
        abla.derive_ident(seed_primary, "pk_p:salt_v1", 6),
    }
    id_attk = {
        abla.derive_ident(seed_attacker, "js_dec:salt_v1", 8),
        abla.derive_ident(seed_attacker, "fn_pred:salt_v1", 9),
        abla.derive_ident(seed_attacker, "pk_p:salt_v1", 6),
    }
    ident_overlap = len(id_priv & id_attk)

    # 3. Full-Pack JS Plaintext Secret, Algorithm, Comment & Fingerprint Elimination
    sample_js = (
        '// Proprietary algorithm comment\n'
        'const MELAKARTAS = ["கனகாங்கி", "தீரசங்கராபரணம்"];\n'
        'const ep = "https://docs.google.com/forms/d/e/secret_form_123/formResponse";\n'
        'const ws = `wss://stream.example.org/live_feed_99`;\n'
        'const tok = ABLA_PROTECT("api_token", "akm_live_token_987654321");\n'
        'console.log(MELAKARTAS[1] + "|" + ep + "|" + ws + "|" + tok);\n'
    )
    url_re = re.compile(r"(?:https|wss)://[^\s\"'`]+")
    js_before_leaks = len(url_re.findall(sample_js)) + 3  # URLs + token + algorithm + comment

    hardened_js, enc_count = abla.harden_js_code(sample_js, seed_primary, "salt_v1", pack_runtime=True)
    js_leaks_after = sum(
        1 for tok in [
            "secret_form_123", "live_feed_99", "akm_live_token_987654321",
            "MELAKARTAS", "Proprietary algorithm", "Advanced-BLA", "__abla_", ".invalid",
        ]
        if tok in hardened_js
    )

    # 4. Node.js Runtime Equivalence Check
    runtime_equiv = None
    if shutil.which("node"):
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
            tf.write(hardened_js)
            tpath = tf.name
        res = subprocess.run(["node", tpath], capture_output=True, text=True, check=True)
        os.unlink(tpath)
        expected = (
            "தீரசங்கராபரணம்|"
            "https://docs.google.com/forms/d/e/secret_form_123/formResponse|"
            "wss://stream.example.org/live_feed_99|"
            "akm_live_token_987654321"
        )
        runtime_equiv = (res.stdout.strip() == expected)

    # 5. Kotlin Android Vault Plaintext & Key-Name Recovery
    vault_kt, shadow_kt, shadow_cls, _ = abla.build_kotlin_vault(
        "com.magicsathish.bench",
        seed_primary,
        "salt_v1",
        [("secret_form_ep", "https://docs.google.com/forms/d/e/secret_form_123/formResponse")],
    )
    kt_leaks_after = (
        (1 if "secret_form_123" in vault_kt else 0)
        + (1 if "secret_form_ep" in vault_kt else 0)
        + (1 if "Advanced-BLA" in vault_kt else 0)
    )
    shadow_invoked = f"{shadow_cls}.evaluateState" in vault_kt and "fun evaluateState" in shadow_kt

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "version": abla.VERSION,
        "seedMode": "csprng_multi_seed",
        "seedPairsTested": len(seeds_private),
        "r8DictionaryTokens": len(dicts[0]),
        "r8DictionaryOverlapWithPublicSeed": max_overlap_vs_public,
        "maxPairwiseR8OverlapAcrossCsprngSeeds": max_pairwise_overlap,
        "identifierOverlapWithPublicSeed": ident_overlap,
        "jsPlaintextLeaksBefore": js_before_leaks,
        "jsPlaintextLeaksAfter": js_leaks_after,
        "jsEncryptedLiteralsCount": enc_count,
        "jsFullPackEnabled": True,
        "jsNodeRuntimeEquivalence": runtime_equiv,
        "kotlinPlaintextAndKeyNameLeaksAfter": kt_leaks_after,
        "kotlinShadowEntangled": shadow_invoked,
        "sizeOverheadRatioJS": round(len(hardened_js) / len(sample_js), 2),
        "elapsedMs": elapsed_ms,
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
