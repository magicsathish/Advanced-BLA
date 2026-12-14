#!/usr/bin/env python3
"""
Advanced-BLA v1.2.2 — Multi-Seed Automated Anti-Strip & Runtime Equivalence Benchmark
Measures:
1. R8 dictionary & identifier divergence across 3 fresh CSPRNG 256-bit seeds and vs DEMO_SEED.
2. Plaintext secret/URL recovery (https://, wss://, simple template URLs, ABLA_PROTECT) in JS & Kotlin.
3. Hardened JS runtime stdout equivalence under Node.js (when Node.js is installed).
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

    # 2. Identifier & Canary Divergence
    id_priv = {
        abla.derive_ident(seed_primary, "js_dec:salt_v1", 7),
        abla.derive_ident(seed_primary, "fn_pred:salt_v1", 9),
        abla.derive_ident(seed_primary, "canary:salt_v1", 8),
    }
    id_attk = {
        abla.derive_ident(seed_attacker, "js_dec:salt_v1", 7),
        abla.derive_ident(seed_attacker, "fn_pred:salt_v1", 9),
        abla.derive_ident(seed_attacker, "canary:salt_v1", 8),
    }
    ident_overlap = len(id_priv & id_attk)

    # 3. JS Plaintext URL/Secret Recovery (https://, wss://, simple template URL, ABLA_PROTECT)
    sample_js = (
        'const ep = "https://docs.google.com/forms/d/e/secret_form_123/formResponse";\n'
        'const ws = `wss://stream.example.invalid/live_feed_99`;\n'
        'const tok = ABLA_PROTECT("api_token", "akm_live_token_987654321");\n'
        'console.log(ep + "|" + ws + "|" + tok);\n'
    )
    url_re = re.compile(r"(?:https|wss)://[^\s\"'`]+")
    js_before_leaks = len(url_re.findall(sample_js)) + (1 if "akm_live_token_987654321" in sample_js else 0)

    hardened_js, enc_count = abla.harden_js_code(sample_js, seed_primary, "salt_v1")
    js_leaks_after = (
        (1 if "secret_form_123" in hardened_js else 0)
        + (1 if "live_feed_99" in hardened_js else 0)
        + (1 if "akm_live_token_987654321" in hardened_js else 0)
    )
    synthetic_canaries_injected = hardened_js.count(".invalid/v1/auth")

    # 4. Node.js Runtime Equivalence Check
    runtime_equiv = None
    if shutil.which("node"):
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
            tf.write(hardened_js)
            tpath = tf.name
        res = subprocess.run(["node", tpath], capture_output=True, text=True, check=True)
        os.unlink(tpath)
        expected = (
            "https://docs.google.com/forms/d/e/secret_form_123/formResponse|"
            "wss://stream.example.invalid/live_feed_99|"
            "akm_live_token_987654321"
        )
        runtime_equiv = (res.stdout.strip() == expected)

    # 5. Kotlin Android Vault Plaintext Recovery
    vault_kt, shadow_kt, shadow_cls, _ = abla.build_kotlin_vault(
        "com.magicsathish.bench",
        seed_primary,
        "salt_v1",
        [("form_ep", "https://docs.google.com/forms/d/e/secret_form_123/formResponse")],
    )
    kt_leaks_after = 1 if "secret_form_123" in vault_kt else 0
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
        "jsPlaintextSecretsBefore": js_before_leaks,
        "jsPlaintextSecretsAfter": js_leaks_after,
        "jsEncryptedCount": enc_count,
        "syntheticCanariesInjected": synthetic_canaries_injected,
        "jsNodeRuntimeEquivalence": runtime_equiv,
        "kotlinPlaintextSecretsBefore": 1,
        "kotlinPlaintextSecretsAfter": kt_leaks_after,
        "kotlinShadowEntangled": shadow_invoked,
        "sizeOverheadRatioJS": round(len(hardened_js) / len(sample_js), 2),
        "elapsedMs": elapsed_ms,
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
