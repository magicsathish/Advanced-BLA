# 🛡️ Advanced-BLA (Advanced Blind LLM Agents) v1.2.2

**Polymorphic Blue Defense Shield for Android (Kotlin / R8 / APK) & Web (Single-HTML / JS / PWA)**  
*Pure Python 3 Stdlib — No Node.js or npm required to run hardening (optional `node --check` runs automatically when Node.js is installed).*

🌐 **Live Page & Seed Generator:** https://magicsathish.github.io/Advanced-BLA/  
🔗 **Quick Links:** [GitHub Repository](https://github.com/magicsathish/Advanced-BLA) • [Benchmark Script](https://github.com/magicsathish/Advanced-BLA/blob/main/benchmark_anti_strip.py) • [Unit Tests (9/9)](https://github.com/magicsathish/Advanced-BLA/blob/main/tests/test_advanced_bla.py) • [Releases](https://github.com/magicsathish/Advanced-BLA/releases) • [Issues](https://github.com/magicsathish/Advanced-BLA/issues)

---

## Why Advanced-BLA? (Fixing `bla` / `anti-bla` Weaknesses)
1. **No Global Static Seed (`anti-bla` Immunity):** Every developer uses their own private `ABLA_PRIVATE_SEED` (256-bit CSPRNG with entropy & repetition validation). Production hardening **hard-fails (`ERR_MISSING_PRIVATE_SEED`)** if no private seed is provided or if it fails quality checks. Even though this engine is open-source, your build's R8 dictionary, identifier names, and canary endpoints are mathematically unique to your secret seed (`0 / 2,400` token overlap against public/attacker seeds).
2. **Android R8 & Kotlin Support:** Generates seed-derived ProGuard/R8 dictionaries (`abla_r8_dict.txt`), `proguard-abla.pro` (auto-included in `app/proguard-rules.pro` when present), `AblaStringVault.kt` (rewriting `ABLA_PROTECT("key", "value")` call sites), and an actively invoked `AblaShadow*.kt` state machine *before* Gradle `d8`/`R8` compiles `classes.dex`.
3. **Pre-Apply Verify Gate & Safe Restore:** Stages hardened files in `.abla-hardened/` and checks balanced braces, `ABLA_PROTECT(...)` call-site removal, zero seed leaks, and `node --check` (when `node` is present) **before** `--apply` promotes files into your workspace. `restore` enforces path/symlink traversal safety and verifies SHA-256 `backup_hashes.json` manifests (preserving backward compatibility with `v1.1.x` backups).

---

## 📊 Reproducible Benchmark (`python3 benchmark_anti_strip.py`)
Generates **3 fresh 256-bit CSPRNG seeds** per run (`csprng_multi_seed`) and compares 2,400 R8 tokens, identifiers, and canary URLs against the public `DEMO_SEED` and across seeds:

| Metric | Result |
| --- | --- |
| Seed Mode | `csprng_multi_seed` (`3` CSPRNG seeds + `DEMO_SEED`) |
| R8 Dictionary Tokens Generated | `2,400` |
| R8 Dictionary Overlap vs Public/Attacker Seed | **`0` (0%)** |
| Max Pairwise R8 Overlap Across CSPRNG Seeds | **`0` (0%)** |
| Identifier & Canary Overlap vs Attacker Seed | **`0` (0%)** |
| JS Plaintext Secrets (`https://`, `wss://`, simple template URLs, `ABLA_PROTECT`) | `3` → **`0`** *(+1 synthetic `.invalid` canary)* |
| Kotlin Vault Plaintext Secrets | `1` → **`0`** *(with active `AblaShadow` call)* |
| Node.js Runtime UTF-8 Decode Equivalence | **`true`** |
| JS Size Overhead Ratio (micro-sample) | **`~8.6x`** |
| Benchmark Execution Time | `~145 ms` |

<details>
<summary>View sample JSON output from <code>python3 benchmark_anti_strip.py</code> (v1.2.2)</summary>

```json
{
  "version": "1.2.2",
  "seedMode": "csprng_multi_seed",
  "seedPairsTested": 3,
  "r8DictionaryTokens": 2400,
  "r8DictionaryOverlapWithPublicSeed": 0,
  "maxPairwiseR8OverlapAcrossCsprngSeeds": 0,
  "identifierOverlapWithPublicSeed": 0,
  "jsPlaintextSecretsBefore": 3,
  "jsPlaintextSecretsAfter": 0,
  "jsEncryptedCount": 3,
  "syntheticCanariesInjected": 1,
  "jsNodeRuntimeEquivalence": true,
  "kotlinPlaintextSecretsBefore": 1,
  "kotlinPlaintextSecretsAfter": 0,
  "kotlinShadowEntangled": true,
  "sizeOverheadRatioJS": 8.52,
  "elapsedMs": 155.25
}
```
</details>

---

## 🔐 Private Seed Setup (MANDATORY — Read Before Running)
> **Kerckhoffs's Principle:** The engine is open-source; **your `ABLA_PRIVATE_SEED` is your private defense key.**

1. Ensure `.gitignore` includes `.abla-seed`, `.env`, `.abla-backup/`, and `.abla-hardened/`.
2. Generate your personal 256-bit seed locally (**NEVER commit `.abla-seed` or `ABLA_PRIVATE_SEED`**):
   ```bash
   advanced-bla init-seed
   # or without installing:
   python3 advanced_bla.py init-seed
   ```
   *(You can also generate one in the browser on the [live page](https://magicsathish.github.io/Advanced-BLA/) — it runs 100% locally via `window.crypto.getRandomValues` with **zero network calls, zero `localStorage`, and zero analytics**; [inspect `index.html` source](https://github.com/magicsathish/Advanced-BLA/blob/main/index.html).)*
3. Add the generated seed to your **GitHub Repository Secrets** as `ABLA_PRIVATE_SEED` (or export `ABLA_PRIVATE_SEED="..."` in CI).

---

## 🚀 Usage

### Install
```bash
pip install .
# or run directly:
python3 advanced_bla.py --help
```

### 1. Android (Kotlin / R8 / Gradle)
Define a local pass-through stub so your app compiles cleanly both **before** hardening and **after** `restore`:
```kotlin
fun ABLA_PROTECT(key: String, value: String): String = value
```
*(Android uses the 2-argument form `ABLA_PROTECT("key", "value")`; Verify Gate allows stub definitions and only blocks unreplaced `ABLA_PROTECT("...")` call sites.)*

```bash
# Step 1: Preview (writes nothing)
advanced-bla harden-android /path/to/android-repo --dry-run

# Step 2: Stage to .abla-hardened/ & verify BEFORE applying
advanced-bla harden-android /path/to/android-repo
advanced-bla verify /path/to/android-repo/.abla-hardened

# Step 3: Promote (re-runs Verify Gate automatically before overwriting)
advanced-bla harden-android /path/to/android-repo --apply

# Undo anytime
advanced-bla restore /path/to/android-repo
```
*(Ensure `app/build.gradle` enables `isMinifyEnabled = true` and references `proguard-rules.pro` or `proguard-abla.pro`.)*

### 2. Web / Single-HTML / JS
JS accepts both `ABLA_PROTECT("value")` and `ABLA_PROTECT("key", "value")`, plus automatic `https://`, `wss://`, and simple non-interpolated template URL string literal hardening (skipping interpolated template literals `` `...${...}...` ``, regexes `/.../`, and comments).
```bash
advanced-bla harden-web dist/ --dry-run
advanced-bla harden-web dist/ --honey-sourcemap
advanced-bla verify dist/.abla-hardened
advanced-bla harden-web dist/ --honey-sourcemap --apply
```

---

## ⚖️ Threat Model & Honest Security Boundaries
- **What Advanced-BLA protects against:** Naive plaintext/regex secret scans (`https://`, `wss://`, simple template URLs, `ABLA_PROTECT`), generic `anti-bla`-style static strippers that assume a shared/discoverable seed (`0/2,400` R8 dictionary & identifier overlap), and casual automated LLM decompilation.
- **What client-side obfuscation CANNOT stop:** Any string decoded on a user's device can still be inspected at runtime (via **Frida** memory hooks or **mitmproxy** network sniffing) or extracted by a **dedicated per-app static/AST deobfuscator** written specifically against that build's decoder function. **Client-side obfuscation is never white-box cryptography.**
- **Recommended Zero-Client-Secret architecture:**
  1. **Backend / Edge Proxy (100% Zero Client Secret):** Move sensitive endpoints (Form/Database URLs, API Keys, core formulas) behind a server or edge proxy (e.g., **Cloudflare Workers**).
  2. **Asymmetric Verification (Offline Apps):** Keep the **Private Signing Key** strictly offline/server-side and embed only the **Public Key** (e.g., ECDSA P-256) in the APK, paired with **Google Play Integrity API** if defending against APK modding.

---

## 🤖 AI-Assisted Development & Audit Disclosure
- **Transparency:** This repository was built with AI assistance under the author's architecture, requirements, and specifications, then verified with automated unit tests ([`tests/test_advanced_bla.py`](https://github.com/magicsathish/Advanced-BLA/blob/main/tests/test_advanced_bla.py)) and red-team review.
- **Your Responsibility:** Provided under the MIT License (as-is, without warranty). Always audit the code yourself and run `--dry-run` + `verify` before applying to production repositories.

---

**Author:** Sathish Kumar Palanisamy (Magic Sathish) • **License:** MIT • [GitHub](https://github.com/magicsathish/Advanced-BLA) • [Releases](https://github.com/magicsathish/Advanced-BLA/releases) • [Issues](https://github.com/magicsathish/Advanced-BLA/issues)
