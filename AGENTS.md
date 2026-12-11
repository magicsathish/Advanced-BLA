# AI Coding Agent Instructions (`AGENTS.md`) — Advanced-BLA

When integrating or running **Advanced-BLA** on behalf of a developer:

1. **NEVER Commit Private Seeds:**
   - NEVER write `ABLA_PRIVATE_SEED` or `.abla-seed` into source files, `README`, Gradle files, or git commits.
   - Instruct the user to store `ABLA_PRIVATE_SEED` strictly inside **GitHub Repository Secrets** or an untracked `.abla-seed` / `.env` file listed in `.gitignore`.
2. **NEVER Ship with `--allow-insecure-demo`:**
   - `--allow-insecure-demo` is strictly for local unit tests. Always require a real `ABLA_PRIVATE_SEED` (>= 32 chars) for release builds.
3. **Mandatory Closed-Loop (Dry-Run -> Stage & Verify -> Apply):**
   - Step 1: Run `python3 advanced_bla.py harden-android <dir> --dry-run` (or `harden-web`) first.
   - Step 2: Run without `--apply` to stage into `.abla-hardened/`, then run `python3 advanced_bla.py verify <dir>/.abla-hardened`.
   - Step 3: Run with `--apply` (which also enforces the built-in Verify Gate before promoting), then run the project's own test suite.
4. **Never Hardcode Private Keys in Client APKs:**
   - Remind the user that client-side hardening raises AI decompiler cost; keep private signing/API keys off the client.
