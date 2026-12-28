# AGENTS.md — Instructions for AI & Automated Contributors

## Mandatory Documentation Sync
- **Keep the in-app Documentation tab up to date:** Whenever you add, change, or remove features, UI tabs, keyboard shortcuts, diagnostic rules, protocol dissectors, CLI flags, MCP tools, AI providers, capture backends, or build scripts, you **must** update `argus_ui/src/docs_view.blood` in the same commit/task.
- Keep `README.md` strictly limited to its four sections (**Project Brief**, **Scope**, **Architecture**, and **Stack**) plus the stylized header and product tags. Put operational guides, CLI usage, and rules reference inside `argus_ui/src/docs_view.blood`.

## Architecture & Invariants
- **Keep `argus_core` pure:** `argus_core` must remain `caps: []` with zero FFI and zero network access. All OS integration lives in `argus_capture`, `argus_ai`, `argus_cli`, or `argus_ui`.
- **No mockups or fake data:** Runtime code must use real, dynamic parsing/OS/API implementations. Synthetic packet bytes belong strictly in `*_tests.blood`.
- **Deterministic first:** Any AI output must remain strictly non-authoritative, request standard Markdown, and stay grounded in cited `EvidenceRef`s, packet IDs, rule IDs, and `CoverageGaps`.

## Security & Licensing
- **API keys:** Encrypt at rest with Windows DPAPI (`%APPDATA%\Argus\secrets.dpapi`), mask by default in UI with per-provider reveal/hide toggles, wipe transient auth buffers after dispatch, and never write keys to reports or logs.
- **TLS for API calls:** Always use OS WinHTTP/Schannel (`argus_ai/native/argus_ai_shim.c`), never Blood's unaudited `std.crypto`/`pkg/tls` for secrets or cloud endpoints.
- **Lab TLS decryption:** Keep `argus_core/src/tls_decrypt.blood` explicitly labeled as experimental/unaudited (`SSLKEYLOGFILE` only).
- **No restricted bundling:** Do not bundle Npcap free edition or GPL `tshark`/Wireshark.

## Build, Lint & Test
- Windows PowerShell: `.\scripts\build.ps1` (supports `-run`, `-SkipTests`)
- Cygwin / Git Bash: `./scripts/build.sh` (keep strict **LF** line endings and `set -o igncr` compatibility)
- Required gates before committing:
  - `blood check` passes with zero errors
  - `blood lint` passes with **0 lint findings**
  - `blood test` passes (including native `argus_ai` DPAPI & async tests)
  - No secrets, `.pcap`/`.pcapng` (outside `fixtures/`), `.etl`, `.dpapi`, or `target/` binaries committed
