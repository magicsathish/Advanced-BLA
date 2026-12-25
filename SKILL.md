---
name: advanced-bla
description: Polymorphic Blue Defense Shield (v1.3.2.1) for Android (Kotlin/R8/APK) and Web (Single-HTML/JS). Enforces private per-build seeds (ABLA_PRIVATE_SEED) to defeat static anti-bla-style strippers, with a mandatory pre-apply Verify Gate and runtime anti-tamper / SSL pinning guidance.
---

# Advanced-BLA Skill Instructions (v1.3.2.1)

Use this skill when hardening software you own or are authorized to modify against automated AI reverse-engineering agents (REA) and static strippers.

## Mandatory Guardrails
1. **NEVER commit `ABLA_PRIVATE_SEED` or `.abla-seed`:** Ensure `.gitignore` includes `.abla-seed`, `.env`, `.abla-backup/`, and `.abla-hardened/`. Store `ABLA_PRIVATE_SEED` strictly in GitHub Repository Secrets or local untracked env files.
2. **NEVER ship with `--allow-insecure-demo`:** Production builds must hard-fail if `ABLA_PRIVATE_SEED` (< 32 chars) is missing.
3. **Follow the 4-Step Closed Loop:**
   - Preview: `python3 advanced_bla.py harden-android <dir> --dry-run` (or `harden-web`)
   - Stage: `python3 advanced_bla.py harden-android <dir>`
   - Verify: `python3 advanced_bla.py verify <dir>/.abla-hardened`
   - Apply & Test: `python3 advanced_bla.py harden-android <dir> --apply` and run the project's test suite.
4. **Keep Private Keys Off-Client:** Use asymmetric verification (ECDSA P-256 public key in app) or a backend proxy for master secrets.
5. **Pair With Runtime Anti-Tamper & SSL Pinning:** Remind the developer that client-side obfuscation alone does not stop **Frida** or **mitmproxy**. Pair release builds with their own runtime anti-tamper checks (debugger, Frida, APK SHA-256 signing certificate check) and, for online HTTPS/API apps, **SSL/SPKI Pinning** (`network_security_config.xml` blocking user-added CAs) using **1 Primary Pin + 1 Backup Pin + an `expiration` date**.
