# 🛡️ Advanced-BLA (Advanced Blind LLM Agents) v1.3.2.1

**Polymorphic Blue Defense Shield for Android (Kotlin / R8 / APK) & Web (Single-HTML / JS / PWA)**  
*Pure Python 3 Stdlib — No Node.js or npm required to run hardening (optional `node --check` runs automatically when Node.js is installed).*

🌐 **Live Page, Manual & Seed Generator:** https://magicsathish.github.io/Advanced-BLA/  
🔗 **Quick Links:** [GitHub Repository](https://github.com/magicsathish/Advanced-BLA) • [Benchmark Script](https://github.com/magicsathish/Advanced-BLA/blob/main/benchmark_anti_strip.py) • [Unit Tests (12/12)](https://github.com/magicsathish/Advanced-BLA/blob/main/tests/test_advanced_bla.py) • [CI Example](https://github.com/magicsathish/Advanced-BLA/blob/main/examples/advanced-bla-ci.yml) • [Releases](https://github.com/magicsathish/Advanced-BLA/releases) • [Issues](https://github.com/magicsathish/Advanced-BLA/issues)

---

## 🛡️ 6 Defense Methods (How Advanced-BLA Works)
1. **Private Seed & Entropy Guard (`init-seed`):** Requires a 256-bit CSPRNG `ABLA_PRIVATE_SEED` with Shannon entropy (`>= 2.8`) & repetition validation. Production hardening **hard-fails (`ERR_MISSING_PRIVATE_SEED`)** if missing or weak, blocking generic `anti-bla` strippers.
2. **Polymorphic R8 Dictionary (`abla_r8_dict.txt` + `proguard-abla.pro`):** Generates **2,400** seed-unique ProGuard/R8 tokens (`0 / 2,400` overlap vs `DEMO_SEED` or any other seed) and auto-links rules into `app/proguard-rules.pro`.
3. **Kotlin String Vault & Active Shadow (`AblaStringVault.kt` + `AblaShadow*.kt`):** XOR-encrypts `ABLA_PROTECT("key", "value")` call sites into a polymorphic vault entangled with an actively invoked `AblaShadow` state machine so R8 cannot strip it.
4. **Web & Single-HTML Full-Pack Polymorphic Shield (`harden-web`):** Strips all `//` & `/* */` comments, minifies whitespace, encrypts `ABLA_PROTECT(...)`, `https://`, `wss://`, and simple template URLs, and **full-packs classic JS logic & datasets into a zero-fingerprint, UTF-8-safe XOR runtime loader** (pass `--no-pack` for strict-CSP environments; ES modules `<script type="module">` remain module-safe and verified via `node --input-type=module --check`).
5. **Synthetic Canaries & Honey Sourcemaps (`--honey-sourcemap`):** Injects seed-derived `.invalid` canary endpoints and optional decoy `.map` sourcemaps to waste automated scrapers' and LLM decompilers' time without affecting runtime behavior.
6. **Pre-Apply Verify Gate & SHA-256 Safe Restore (`verify` + `restore`):** Stages hardened files in `.abla-hardened/`, runs balanced-brace, leak-check, and `node --check` before `--apply`, and enforces path/symlink traversal safety + SHA-256 `backup_hashes.json` verification on `restore` (preserving backward compatibility with `v1.1.x` backups).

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
<summary>View sample JSON output from <code>python3 benchmark_anti_strip.py</code> (v1.3.2.1)</summary>

```json
{
  "version": "1.3.2.1",
  "seedMode": "csprng_multi_seed",
  "seedPairsTested": 3,
  "r8DictionaryTokens": 2400,
  "r8DictionaryOverlapWithPublicSeed": 0,
  "maxPairwiseR8OverlapAcrossCsprngSeeds": 0,
  "identifierOverlapWithPublicSeed": 0,
  "jsPlaintextLeaksBefore": 5,
  "jsPlaintextLeaksAfter": 0,
  "jsEncryptedLiteralsCount": 3,
  "jsFullPackEnabled": true,
  "jsNodeRuntimeEquivalence": true,
  "kotlinPlaintextAndKeyNameLeaksAfter": 0,
  "kotlinShadowEntangled": true,
  "sizeOverheadRatioJS": 10.38,
  "elapsedMs": 156.34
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

## 📖 Developer User Manual (Android, Web, CI & Restore)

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

# Step 4: Undo anytime after build
advanced-bla restore /path/to/android-repo
```
*(Ensure `app/build.gradle` enables `isMinifyEnabled = true` and references `proguard-rules.pro` or `proguard-abla.pro`. For GitHub Actions, see [`examples/advanced-bla-ci.yml`](https://github.com/magicsathish/Advanced-BLA/blob/main/examples/advanced-bla-ci.yml).)*

### 2. Web / Single-HTML / JS
JS accepts both `ABLA_PROTECT("value")` and `ABLA_PROTECT("key", "value")`, plus automatic `https://`, `wss://`, and simple non-interpolated template URLs string literal hardening:
```bash
advanced-bla harden-web dist/ --dry-run
advanced-bla harden-web dist/ --honey-sourcemap
advanced-bla verify dist/.abla-hardened
advanced-bla harden-web dist/ --honey-sourcemap --apply
```

### 3. Pair With Your Own Runtime Anti-Tamper & SSL Pinning
Static obfuscation defends against regex scans and generic static strippers, not live **Frida** hooks or **mitmproxy** traffic interception. For production release builds, add:
- **Runtime Anti-Tamper:** Debugger detection, Frida detection, and APK signing certificate SHA-256 verification.
- **SSL / SPKI Pinning (online HTTPS/API apps only):** Configure `network_security_config.xml` to trust system CAs only (blocking user-installed proxy certificates) and pin **1 Primary SPKI SHA-256 Pin + 1 Backup Pin + an `expiration` date** so certificate renewals never lock out live users.

---

## 🤖 Use With Any AI Coding Agent (Copy-Paste Prompt)
This repository ships with [`AGENTS.md`](https://github.com/magicsathish/Advanced-BLA/blob/main/AGENTS.md) and [`SKILL.md`](https://github.com/magicsathish/Advanced-BLA/blob/main/SKILL.md) so any AI coding assistant can follow the exact closed-loop rules automatically. Copy and paste this prompt into ChatGPT, Gemini, Claude, or Cursor:

```text
Read https://github.com/magicsathish/Advanced-BLA (including AGENTS.md and SKILL.md) and integrate Advanced-BLA v1.3.2.1 into my project using the mandatory 4-step workflow (--dry-run -> stage -> verify -> --apply). NEVER commit ABLA_PRIVATE_SEED or .abla-seed to Git, and remind me to store ABLA_PRIVATE_SEED in GitHub Repository Secrets. Also remind me to pair release builds with my own Runtime Anti-Tamper checks (debugger, Frida, APK SHA-256 signing certificate check) and, for online HTTPS/API apps, SSL/SPKI Pinning (network_security_config.xml blocking user-added CAs with 1 Primary Pin + 1 Backup Pin + expiration date).
```

---

## ⚖️ Threat Model & Honest Security Boundaries
- **What Advanced-BLA does:** Defeats generic `anti-bla`-style static strippers that rely on a shared/known seed (`0/2,400` R8 dictionary & identifier overlap), hides plaintext URL/API literals from naive regex scans, and raises automated LLM/decompiler analysis cost.
- **What client-side obfuscation CANNOT stop:** Any string decoded on a user's device can still be inspected at runtime (via **Frida** memory hooks or **mitmproxy** network sniffing) or extracted by a **dedicated per-app static/AST deobfuscator** written specifically against that build's decoder function. **Client-side obfuscation is never white-box cryptography.**
- **How to achieve Zero Client Secrets:**
  1. **Backend / Edge Proxy (100% Zero Client Secret):** Move sensitive endpoints (Form/Database URLs, API Keys, core formulas) behind a server or edge proxy (e.g., **Cloudflare Workers**).
  2. **Asymmetric Verification (Offline Apps):** Keep the **Private Signing Key** strictly offline/server-side and embed only the **Public Key** (e.g., ECDSA P-256) in the APK, paired with **Google Play Integrity API** if defending against APK modding.
  3. **Your Own Runtime Anti-Tamper & SSL Pinning:** Pair build-time hardening with your own **runtime anti-tamper** checks (Frida/debugger/signature verification) and **SSL/Certificate Pinning** (e.g., blocking user-added CAs in `network_security_config.xml`) to defend against live runtime inspection.

---

## 🤖 AI-Assisted Development & Audit Disclosure
- **Transparency:** This repository was built with AI assistance under the author's architecture, requirements, and specifications, then verified with automated unit tests ([`tests/test_advanced_bla.py`](https://github.com/magicsathish/Advanced-BLA/blob/main/tests/test_advanced_bla.py)) and red-team review.
- **Your Responsibility:** Provided under the MIT License (as-is, without warranty). Always audit the code yourself and run `--dry-run` + `verify` before applying to production repositories.

---

**Author:** Sathish Kumar Pazhanisamy (Magic Sathish) • **License:** MIT • [GitHub](https://github.com/magicsathish/Advanced-BLA) • [Releases](https://github.com/magicsathish/Advanced-BLA/releases) • [Issues](https://github.com/magicsathish/Advanced-BLA/issues)
