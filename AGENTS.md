# AI Coding Agent Instructions (`AGENTS.md`) — Advanced-BLA v1.3.2.1

When integrating or running **Advanced-BLA v1.3.2.1** on behalf of a developer:

1. **NEVER Commit Private Seeds:**
   - NEVER write `ABLA_PRIVATE_SEED` or `.abla-seed` into source files, `README`, Gradle files, or git commits.
   - Instruct the user to store `ABLA_PRIVATE_SEED` strictly inside **GitHub Repository Secrets** or an untracked `.abla-seed` / `.env` file listed in `.gitignore`.
2. **NEVER Ship with `--allow-insecure-demo`:**
   - `--allow-insecure-demo` is strictly for local unit tests. Always require a real `ABLA_PRIVATE_SEED` (>= 32 chars) for release builds.
3. **Mandatory Closed-Loop (Dry-Run -> Stage & Verify -> Apply):**
   - Step 1: Run `python3 advanced_bla.py harden-android <dir> --dry-run` (or `harden-web`) first.
   - Step 2: Run without `--apply` to stage into `.abla-hardened/`, then run `python3 advanced_bla.py verify <dir>/.abla-hardened`.
   - Step 3: Run with `--apply` (which also enforces the built-in Verify Gate before promoting), then run the project's own test suite.
4. **Keep Private Keys Off-Client:**
   - Remind the user that client-side obfuscation raises AI decompiler cost; keep private signing/API keys server-side or use asymmetric verification (ECDSA P-256 public key in app).
5. **Pair With Runtime Anti-Tamper & SSL Pinning (For Live Runtime Defense):**
   - Static build-time hardening cannot stop **Frida** memory hooks or **mitmproxy** network sniffing alone.
   - Remind the developer to add their own **Runtime Anti-Tamper** checks (debugger detection, Frida check, APK SHA-256 signing certificate verification) for release builds.
   - For online HTTPS/API apps (not needed for 100% offline apps), remind the developer to add **SSL / Public-Key Pinning** (`network_security_config.xml` blocking user-installed CAs) with **1 Primary SPKI SHA-256 Pin + 1 Backup Pin + an `expiration` date** so certificate renewals never lock out live users.
