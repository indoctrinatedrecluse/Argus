# Changelog

All notable changes to **ARGUS** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-29

First public `1.0.0` release of **ARGUS** — a Blood-first, deterministic network forensics and packet intelligence workbench.

### Added
- **Pure Deterministic Forensics Engine (`argus_core`, `caps: []`, zero FFI / zero network):**
  - Classic PCAP (LE/BE, µs/ns) and PCAPNG (SHB/IDB/EPB/SPB, `if_tsresol` overflow-safe timestamps) parsers.
  - Linktypes: Ethernet (incl. QinQ `802.1Q`/`802.1ad` up to 2 VLAN tags), BSD Loopback (`0`), Raw IP (`101`), Linux SLL (`113`), Linux SLL2 (`276`).
  - L2–L7 dissectors: ARP, IPv4 (TTL/DF/DSCP, RFC 1071 checksum verification), IPv6, ICMP/ICMPv6 (NDP labels), TCP (options, MSS, Window Scale, SACK, RFC 7323 Timestamps), UDP, DNS (incl. DNS-over-TCP, EDNS0 OPT, A/AAAA/CNAME answers + TTL), DHCP, HTTP/1.x (incl. chunked encoding), HTTP/2 (preface + RFC 9113 framing), WebSocket (RFC 6455, coalesced multi-frame), TLS (SNI, ALPN, Alerts, X.509 cert metadata, JA3/JA3S MD5), QUIC (RFC 9000), plus lightweight extra protocol analyzers (STUN/TURN, SMB2/3, NTP, SSH, MQTT, SNMP, VoIP, email/legacy, ops/DB, enterprise LAN).
  - Bounded IPv4/IPv6 fragment reassembly wired into `CoverageGaps`, wrap-safe TCP stream reassembly, Shannon entropy & magic-byte content sniffing, byte-offset `FieldSpan` packet anatomy, `stream_parts`, `flow_diagnoses`, and `explain_packet`.
  - Experimental lab-only TLS 1.3 decryption (`SSLKEYLOGFILE`, explicitly labeled unaudited).
  - 22 deterministic diagnostic rule families with replayable `ReplayManifest` (FNV-1a64 fingerprint), `CausalChain`s, exact `EvidenceRef`s, and deterministic capture diffing (`CaptureDiff`).
  - Payload ASCII/hex (`0x...`) search, display filter parser (`has_finding`, `rst`, `syn`, `fin`, `ack`, `psh`, `malformed`, `frag`, protocol/host/port/info comparisons), and exports: deterministic JSON, CSV, Markdown, HTML, filtered PCAP, and TCP stream text.
  - Comprehensive unit tests and fuzz suites covering arbitrary bytes, mutated PCAP/PCAPNG, hostile DNS compression pointers, `stream_parts`, `flow_diagnoses`, `build_packet_anatomy`, and `explain_packet`.
- **Native Capture & OS Integration (`argus_capture`):**
  - Dynamic Npcap (`wpcap.dll`) / POSIX `libpcap` (`dlopen`) adapter discovery with zero link-time dependency and no restricted bundling.
  - Built-in Windows `pktmon.exe` live capture workflow (snaplen profiles, UAC `Relaunch as Admin`, ETL → PCAPNG conversion).
  - Native Win32 Open/Save dialogs, clipboard copy (`CF_UNICODETEXT` on Windows; shell-free `pbcopy`/`wl-copy`/`xclip` on POSIX), system DPI telemetry, and Blood-themed app icon wired into executable and title bar.
- **BYOK AI Analysis & Auto-Updater (`argus_ai`):**
  - Bring-Your-Own-Key support for OpenAI, OpenRouter, DeepSeek, Gemini/Google AI Studio, and Ollama/local endpoints with custom endpoint URLs and standard Markdown rendering.
  - Non-authoritative evidence bundling (~12 KiB severity/latency-ranked), redaction preview, multi-turn conversation memory, SSE streaming, clickable packet/flow/rule citations, and persistent per-capture history.
  - OS TLS transport only (WinHTTP/Schannel on Windows; dynamic `dlopen` `libcurl` + `pthread` workers on POSIX) with immediate volatile auth-buffer wiping.
  - Theme-consistent **Version & Updates** auto-updater inside Settings: checks GitHub Releases `update-manifest.json` over HTTPS, strictly allows trusted GitHub release hosts, downloads asynchronously with a theme-consistent progress bar (KB/MB, %, Cancel), verifies mandatory SHA-256 against the manifest before enabling launch (deleting on mismatch), auto-detects and passes the current install directory (`/DIR=`) to update in place, and supports opt-in update checks on launch.
- **CLI & MCP Server (`argus_cli`):**
  - Deterministic JSON capture analysis, `--diff`, `--keylog`, `--devices`, `--pktmon-status`, `--etl2pcap`, `--version`, and stdio JSON-RPC 2.0 `--mcp` server with 9 forensic tools.
- **Responsive GPU-Accelerated Desktop UI (`argus_ui`):**
  - 11 tabs: `Analysis`, `Capture`, `Flows`, `Protocols`, `Topology`, `Diagnostics`, `Diff`, `AI Analyze`, `Settings`, `Docs`, and `Reports`.
  - Logical-point layout architecture with centralized `CockpitLayout` two-way vertical budgeting, pitch-derived row caps, proportional space-filling, wrapping vs `TextTrim.Cap` discipline, glyph-budgeted hex/JSON monospace sizing, and multi-tier compact labels.
  - Interactive forensics tools: quick filter chips, payload search hit counter + Prev/Next navigation, sortable Packet List headers, bidirectional `FieldSpan` → Hex byte highlighting, `Stream (TCP)` ASCII/Hex/Parts views with `FlowDiagnosis`, paginated filterable `Reconstructed` events, pane maximize/restore, bookmarks/notes, timeline zoom, and rich baseline `Diff` inventory.
  - Complete in-app Documentation tab kept in sync with all features, rules, CLI flags, MCP tools, and limitations.
- **Packaging, Fixtures & CI/CD:**
  - Deterministic Blood-themed vector icon (`assets/argus.png`, `assets/argus.ico`) embedded via pure Win32 resource updater.
  - Inno Setup 6 Windows installer (`installer/argus.iss`) with custom install directory page, auto-detection of previous install dir (`UsePreviousAppDir=yes` / `/DIR=`), Start Menu and Desktop shortcut checkboxes, PATH option, optional `.pcap`/`.pcapng` file association, optional launch-after-install checkbox, and Control Panel uninstall entry with icon.
  - 5 synthetic RFC-layout test fixtures in `fixtures/` (`mixed_protocols.pcap`, `tcp_anomalies.pcap`, `dns_http_arp.pcap`, `tls_ws_vlan.pcap`, `pcapng_frags.pcapng`).
  - Tag-triggered cross-platform GitHub Actions release workflow building **Windows x64** (portable zip + setup exe), **Linux x64** (portable `.tar.gz`), and **macOS arm64** (portable `.tar.gz`), plus unified `SHA256SUMS.txt` and `update-manifest.json`.

### Changed
- Bumped canonical `engine_version` and `rule_set_version` to `1.0.0` (displayed in Settings, status bar, CLI `--version`, reports, and installer).
- Default `TCP SYN/RST` saved filter preset corrected to `syn || rst` to match the display-filter grammar.

### Security
- Windows DPAPI encryption at rest for BYOK API keys (`%APPDATA%\Argus\secrets.dpapi`), masked by default with per-provider reveal/hide toggles; keys are never written to reports or logs.
- Auto-updater enforces HTTPS-only trusted GitHub release hosts and mandatory SHA-256 verification before launching any downloaded installer (mismatched downloads are deleted immediately).

[Unreleased]: https://github.com/indoctrinatedrecluse/Argus/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/indoctrinatedrecluse/Argus/releases/tag/v1.0.0
