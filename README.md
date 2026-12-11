# 🛡️ Advanced-BLA (Advanced Blind LLM Agents) v1.1.0

**Polymorphic Blue Defense Shield for Android (Kotlin / R8 / APK) & Web (Single-HTML / JS / PWA)**  
*Pure Python 3 Stdlib — Zero Node.js, Zero External Dependencies, Zero ART `VerifyError`.*

🌐 **Live Page & Seed Generator:** https://magicsathish.github.io/Advanced-BLA/

---

## Why Advanced-BLA? (Fixing `bla` / `anti-bla` Weaknesses)
1. **No Global Static Seed (`anti-bla` Immunity):** Every developer uses their own private `ABLA_PRIVATE_SEED` (256-bit CSPRNG). Production hardening **hard-fails (`ERR_MISSING_PRIVATE_SEED`)** if no private seed is provided. Even though this engine is public, your build's R8 dictionary, string keystreams, and shadow state machines are mathematically unique to your secret seed.
2. **Keyed Split-State Entanglement:** Never stores a central manifest or single seed constant listing injected decoys.
3. **Android First-Class Support (`0% ART VerifyError`):** Generates seed-derived ProGuard/R8 dictionaries (`abla_r8_dict.txt`), `proguard-abla.pro` (auto-included in `app/proguard-rules.pro` when present), `AblaStringVault.kt` (rewriting `ABLA_PROTECT(...)` call sites), and opaque-predicate shadow classes *before* Gradle `d8`/`R8` compiles `classes.dex`.
4. **Pre-Apply Verify Gate:** Stages hardened files in `.abla-hardened/` and runs syntax, inline `<script>` `node --check`, and plaintext survivor checks **before** `--apply` promotes files into your workspace.

---

## 📊 Reproducible Benchmark (`python3 benchmark_anti_strip.py`)
Measured against `DEMO_SEED` / static-seed guessing (`salt_v1`):

| Metric | Result |
| --- | --- |
| R8 Dictionary Tokens Generated | `2,400` |
| R8 Dictionary Overlap vs Public/Attacker Seed | **`0` (0%)** |
| Identifier & Canary Overlap vs Attacker Seed | **`0` (0%)** |
| Plaintext URL/Secret Survivors (JS & Kotlin) | `2` → **`0`** |
| Node.js Runtime UTF-8 Decode Equivalence | **`true`** |
| Benchmark Execution Time | `~175 ms` |

---

## 🔐 Private Seed Setup (MANDATORY — Read Before Running)
> **Kerckhoffs's Principle:** The engine is open-source; **your `ABLA_PRIVATE_SEED` is your private defense key.**

1. Ensure `.gitignore` includes `.abla-seed`, `.env`, `.abla-backup/`, and `.abla-hardened/`.
2. Generate your personal 256-bit seed locally (**NEVER commit `.abla-seed` or `ABLA_PRIVATE_SEED`**):
   ```bash
   python3 advanced_bla.py init-seed
   ```
3. Add the generated seed to your **GitHub Repository Secrets** as `ABLA_PRIVATE_SEED` (or export `ABLA_PRIVATE_SEED="..."` in CI).

---

## 🚀 Usage

### Install (Optional PyPI / Local)
```bash
pip install .
# or run directly:
python3 advanced_bla.py --help
```

### 1. Android (Kotlin / R8 / Gradle)
```bash
# Step 1: Preview (writes nothing)
python3 advanced_bla.py harden-android /path/to/android-repo --dry-run

# Step 2: Stage to .abla-hardened/ & verify BEFORE applying
python3 advanced_bla.py harden-android /path/to/android-repo
python3 advanced_bla.py verify /path/to/android-repo/.abla-hardened

# Step 3: Promote (re-runs Verify Gate automatically before overwriting)
python3 advanced_bla.py harden-android /path/to/android-repo --apply

# Undo anytime
python3 advanced_bla.py restore /path/to/android-repo
```
*(Ensure `app/build.gradle` enables `isMinifyEnabled = true` and references `proguard-rules.pro` or `proguard-abla.pro`.)*

### 2. Web / Single-HTML / JS
```bash
python3 advanced_bla.py harden-web dist/ --dry-run
python3 advanced_bla.py harden-web dist/ --honey-sourcemap
python3 advanced_bla.py verify dist/.abla-hardened
python3 advanced_bla.py harden-web dist/ --honey-sourcemap --apply
```

---

## ⚖️ Honest Security Boundaries & Zero-Client-Secret Architecture
- **What Advanced-BLA does:** Raises AI/LLM reverse-engineering analysis cost, defeats default decompilers, and blocks static `anti-bla`-style strippers when used with a private `ABLA_PRIVATE_SEED`.
- **What client-side hardening CANNOT do:** Any code that executes on a user's device can still be inspected at runtime (e.g., via Frida memory hooks or mitmproxy network sniffing) or targeted by a dedicated per-app static extraction. **Client-side obfuscation is never white-box cryptography.**
- **How to achieve Zero Client Secrets:**
  1. **Backend / Edge Proxy (100% Zero Client Secret):** Move sensitive endpoints (Form/Database URLs, API Keys, core formulas) behind a server or edge proxy (e.g., **Cloudflare Workers**).
  2. **Asymmetric Verification (Offline Apps):** Keep the **Private Signing Key** strictly offline/server-side and embed only the **Public Key** (e.g., ECDSA P-256) in the APK, paired with **Google Play Integrity API** if defending against APK modding.

---

**Author:** Sathish Kumar Palanisamy (Magic Sathish) | **License:** MIT
