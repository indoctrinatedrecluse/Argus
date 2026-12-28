<div align="center">

# ARGUS

**Deterministic Network Forensics & Packet Intelligence Workbench — Made with Blood**

![Made with Blood](https://img.shields.io/badge/Made%20with-Blood%200.0.25-00b8d9?style=for-the-badge)
![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0c1625?style=for-the-badge&logo=windows&logoColor=2dd4f5)
![Core](https://img.shields.io/badge/argus__core-caps%3A%20%5B%5D%20Zero--FFI-2ce59b?style=for-the-badge)
![Formats](https://img.shields.io/badge/Captures-PCAP%20%7C%20PCAPNG-152842?style=for-the-badge)
![Protocols](https://img.shields.io/badge/Protocols-TLS%201.3%20%7C%20WS%20%7C%20HTTP%20%7C%20DNS%20%7C%20DHCP%20%7C%20QUIC-1f3652?style=for-the-badge)
![AI](https://img.shields.io/badge/AI-BYOK%20%2B%20MCP%20Server-f5b942?style=for-the-badge)
![Security](https://img.shields.io/badge/Secrets-Windows%20DPAPI%20%2B%20WinHTTP-ff5b6b?style=for-the-badge)
![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=for-the-badge)

</div>

---

## Project Brief

**ARGUS** is a Blood-first, deterministic network forensics and packet analysis platform designed to inspect, explain, and diagnose `.pcap` and `.pcapng` captures with byte-level evidence traceability. Every finding links back to exact packet IDs, byte spans, and replayable capture manifests, pairing a pure zero-capability analysis core with a native GPU-accelerated Windows UI, a headless CLI/MCP server, and optional background BYOK AI explanations.

---

## Scope

- **Deterministic Dissection & Reassembly:** Classic PCAP (LE/BE, µs/ns) and PCAPNG (multi-section SHB, IDB `if_tsresol`, EPB, SPB); Ethernet (+ 802.1Q VLAN), ARP, IPv4/IPv6 (fragmentation & overlap), ICMP/ICMPv6, TCP (wrap-safe retrans/dup-ACK, bounded 64 KiB/dir + 32-segment out-of-order stream reassembly), UDP, DNS (loop-guarded compression & latency), TLS 1.2/1.3 metadata + ASN.1 DER X.509 leaf certificates + optional lab `SSLKEYLOGFILE` decryption, HTTP/1.x (`CL+TE` conflict), RFC 6455 WebSockets, DHCP, and QUIC (RFC 9000) long-header inspection.
- **Forensic Diagnostics & Correlation:** 12 deterministic rule families with exact `ByteSpan` `EvidenceRef`s, FNV-1a64 `ReplayManifest`, explicit `CoverageGaps`, `CausalChain` synthesis, capture-to-capture diffing, and deterministic JSON report export.
- **Native Windows Live Capture:** Built-in Windows `pktmon` control and ETL-to-PCAPNG conversion (requires Administrator elevation for live capture), Win32 native file dialogs, and optional runtime `wpcap.dll` adapter listing without bundling Npcap or `tshark`.
- **AI Intelligence (Non-Authoritative):**
  - *Option A (In-App BYOK):* Background-executed Markdown explanations via OpenAI (& compatible), OpenRouter (& compatible), DeepSeek, Gemini / Google AI Studio, and local Ollama with IP/domain/SNI redaction, custom endpoints, reveal/hide key toggles, OS WinHTTP/Schannel TLS, and Windows DPAPI secret encryption at rest.
  - *Option C (MCP Server):* `argus.exe --mcp` stdio JSON-RPC 2.0 server exposing deterministic analysis, evidence summarization, diffing, and capture-status tools to external AI agents.
- **Native Workbench UI:** Dark-mode GPU-accelerated desktop workbench with a responsive, resize-adaptive layout featuring Analysis (Filters, Topology/TCP Sequence ladder, Flow Health, Timeline, virtualized Packet List, Inspector, color-coded Hex/ASCII/Fields viewer), Capture, Flows, Protocols, Topology, Diagnostics, Diff, AI Analyze, Settings, in-app Documentation, and Reports tabs.
- **Out of Scope:** Bundling Npcap free edition or GPL `tshark`/Wireshark, treating AI output as authoritative proof, or using unaudited pure-Blood crypto for API keys or cloud transport.

---

## Architecture

```mermaid
flowchart LR
    subgraph Sources["Inputs & OS Boundaries"]
        PCAP["PCAP / PCAPNG Files"]
        KEYLOG["SSLKEYLOGFILE (Lab)"]
        PKTMON["Windows pktmon / Optional Npcap"]
        LLM["BYOK Cloud / Local Ollama"]
    end

    subgraph Core["argus_core (caps: [], Pure Blood)"]
        READ["pcap / pcapng Readers"]
        DISSECT["L2-L7 Dissectors\n(IPv4/6, TCP, DNS, TLS, X.509, HTTP, WS, DHCP, QUIC)"]
        FLOW["Flows & Bounded\nOOO TCP Streams"]
        RULES["12 Rule Families,\nCausalChains & Diff"]
        READ --> DISSECT --> FLOW --> RULES
    end

    subgraph Shims["Narrow Win32 C FFI Boundaries"]
        CAP["argus_capture\n(pktmon, wpcap.dll, Win32 Dialogs)"]
        AI["argus_ai\n(Async WinHTTP/Schannel, DPAPI, Markdown)"]
    end

    subgraph Surfaces["User & Agent Surfaces"]
        UI["argus_ui (target/argus_ui.exe)\nNative GPU Workbench + Docs + BYOK"]
        CLI["argus_cli (target/argus.exe)\nJSON CLI + stdio MCP Server"]
    end

    PCAP --> READ
    KEYLOG --> DISSECT
    PKTMON --> CAP --> UI
    CAP --> CLI
    RULES --> UI
    RULES --> CLI
    RULES --> AI
    AI <-->|"HTTPS / HTTP\n(Background Thread)"| LLM
    AI --> UI
    MCP["External AI Agents"] <-->|"JSON-RPC 2.0 (stdio)"| CLI
```

---

## Stack

| Layer | Technology |
| :--- | :--- |
| **Language & Toolchain** | **Blood `0.0.25`** (`std`, `std.crypto`, `std.json`, `std.Tape` fuzzing) |
| **Native UI & Rendering** | Blood `pkg/ui`, `pkg/ui.app`, `ui.canvas` (GPU-accelerated desktop UI) |
| **OS Capture Boundary** | C FFI shim (`comdlg32`, `user32`, `advapi32`), Windows `pktmon`, optional dynamic `wpcap.dll` |
| **AI Transport & Secrets** | C FFI shim (`winhttp` / OS Schannel TLS, `crypt32` Windows DPAPI, Win32 worker threads) |
| **Agent Integration** | Stdio JSON-RPC 2.0 **MCP** server (`argus.exe --mcp`) |
| **Native Compiler** | Clang / LLVM (Windows x64) |
| **Build Automation** | PowerShell (`scripts/build.ps1`) & Cygwin-compatible Bash (`scripts/build.sh`) |
