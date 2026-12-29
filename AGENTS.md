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

## UI Layout & Responsiveness (`argus_ui`)
- **Logical points only:** `ui.View.width()` / `height()` already return logical points in Blood `pkg/ui`. **Never** divide them by `s.dpi_scale` (keep `dpi_scale` strictly for display/telemetry such as the status bar indicator).
- **Centralized geometry & two-way vertical budgeting:** Derive shell heights, sidebars, HUD fit, and center split once in `CockpitLayout` (`shell_heights`, `sidebar_fit`, `cockpit_hud_fit` in `argus_ui/src/cockpit.blood`). Drop sidebars before shrinking center below `center_min`. On short windows, shrink flexible zones in priority order down to explicit floors; on tall windows, cap `bot_raw` and redistribute surplus back to `topo_fit` and `tl_h`.
- **Pitch-derived row caps & proportional space-filling:** Compute visible list/bar/card counts from real height ÷ row pitch (with a hidden-count note when Diagnostics truncates). When panes have leftover height, scale type, padding, gaps, and bar thickness within bounded factors (`fscale` / `dsc` / `tsc`) and reveal real derived detail instead of leaving empty voids.
- **Wrapping vs trimming split:** Single-line chrome, tabs, buttons, chips, and tabular cells use `text_trim: ui.TextTrim.Cap` with `v.button_box` / `v.text_box(..., .Fill, .Hug, ...)`. Prose, Docs paragraphs, CLI code lines, AI markdown, finding summaries, and hex/ASCII dumps use dedicated wrapping styles (no `text_trim`) with `v.text_box(..., .Fill, .Hug, ...)` so text wraps instead of clipping.
- **Fitted monospace, columns & labels:** Fit hex-dump and Reports JSON font sizes from row glyph count (sizing the Reports preview budget from visible `lines × cols`). Scale fixed Packet List column widths/minimums with cell font size, reserve `ep_w` before `info_w`, shed columns in order (`Info`, `Len`, `Time`), and pass the actual container width (`lay.center_w` when maximized, `lay.list_w` when split). Use full → compact → tiny/glyph label tiers and structural `v.col`/`v.row` alignment over manual `v.stack` offset hacks.
- **Native async tests:** Wait on the shim's completion event (`argus_http_post_async_wait`) rather than fixed poll-count loops.

## Build, Lint & Test
- Windows PowerShell: `.\scripts\build.ps1` (supports `-run`, `-SkipTests`)
- Cygwin / Git Bash: `./scripts/build.sh` (keep strict **LF** line endings and `set -o igncr` compatibility)
- Required gates before committing:
  - `blood check` passes with zero errors
  - `blood lint` passes with **0 lint findings**
  - `blood test` passes (including native `argus_ai` DPAPI & async tests)
  - No secrets, `.pcap`/`.pcapng` (outside `fixtures/` or `examples/`), `.etl`, `.dpapi`, or `target/` binaries committed
