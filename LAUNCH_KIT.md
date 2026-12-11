# Advanced-BLA v1.1.0 — Global Launch Kit

## 1. GitHub Repository About & Topics
Set these in **GitHub Repo -> About (gear icon)**:
- **Website:** `https://magicsathish.github.io/Advanced-BLA/`
- **Description:** `Polymorphic Blue Defense Shield for Android (Kotlin/R8/APK) & Web (Single-HTML/JS). Enforces private per-build seeds to defeat anti-bla static strippers. Pure Python 3.`
- **Topics:** `android-security`, `reverse-engineering`, `obfuscation`, `r8`, `proguard`, `ai-agents`, `blue-team`, `python`, `security-tools`, `counter-rea`

---

## 2. Hacker News — Show HN Draft (`news.ycombinator.com/submit`)
**Title:** `Show HN: Advanced-BLA – Fixing BLA's static seed leak with per-build private seeds + Android R8`  
**URL:** `https://github.com/magicsathish/Advanced-BLA`

**Body (comment immediately after posting):**
> I built **Advanced-BLA** (pure Python 3 stdlib, zero dependencies) after looking at how `anti-bla` stripped `qybaihe/bla` bundles (142 KB -> 1.3 KB) because decoys shared a discoverable static seed.
>
> **How Advanced-BLA differs:**
> 1. **Hard-fail on missing private seed (`ERR_MISSING_PRIVATE_SEED`):** Refuses to run production hardening without `ABLA_PRIVATE_SEED` (>=32 chars via env / GitHub Secret). Two different seeds produce 0/2,400 overlapping R8 dictionary tokens and 0 overlapping identifiers (`python3 benchmark_anti_strip.py`).
> 2. **Android R8/Kotlin Pre-Compile Shield (`0% ART VerifyError`):** Rewrites `ABLA_PROTECT("k", "v")` call sites to a split-key `AblaStringVault.kt`, generates a seed-derived R8 obfuscation dictionary + `proguard-abla.pro`, and injects `$7x^2 + 6 \not\equiv y^2 \pmod 7$` opaque predicates before Gradle compiles `classes.dex`.
> 3. **Pre-Apply Verify Gate:** Stages into `.abla-hardened/` and runs `node --check` (including inline HTML `<script>` blocks) + plaintext survivor checks before `--apply`.
>
> **Honest limits:** Client-side hardening raises AI decompiler cost and stops generic public strippers, not Frida/mitmproxy runtime inspection. Keep private signing keys off-client (ECDSA P-256 public key in app) or behind a backend proxy.

---

## 3. Reddit Draft (`r/ReverseEngineering`, `r/androiddev`, `r/netsec`, `r/gamedev`)
**Title:** `Advanced-BLA v1.1.0: Why static-seed obfuscators fail against anti-bla, and how per-build private seeds + Android R8 fix it (MIT, Pure Python 3)`

**Body:**
- Live Demo & Seed Gen: `https://magicsathish.github.io/Advanced-BLA/`
- Repo: `https://github.com/magicsathish/Advanced-BLA`
- Reproducible Benchmark (`python3 benchmark_anti_strip.py`):
  - `2,400` R8 dictionary tokens -> **0 overlap** against public/attacker seed
  - Identifier & canary overlap -> **0**
  - Plaintext URL/secret survivors -> **0** (JS & Kotlin)
  - Node.js runtime UTF-8 equivalence -> **`true`** (`~175 ms`)
- Built specifically for mobile/CI developers (no Node.js 24 required) with strict zero-secret-commit guardrails in `SKILL.md` and `AGENTS.md`.

---

## 4. AI Agent Directories & Awesome Lists
- Submit `SKILL.md` repo to: `agentskillshub.top`, `skillsllm.com`
- PR to: `awesome-android-security`, `awesome-reverse-engineering`
- Publish to PyPI (`pyproject.toml` included):
  ```bash
  python3 -m build && python3 -m twine upload dist/*
  ```
