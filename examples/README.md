# ARGUS Learning Examples

This folder ships with **ARGUS** as a hands-on, sanitized tutorial library to help you explore packet forensics, filters, visualizers, deterministic rules, diffing, CLI analysis, and MCP tools.

All captures here are **100% synthetic RFC-layout packet traces** — no real user, host, or production network traffic is included.

## Included Captures

| File | Pkts | Flows | Highlights & Rules Triggered | Best Tabs / Tools to Practice |
|---|---:|---:|---|---|
| `01_basics_mixed_protocols.pcap` | 13 | 5 | DNS latency, TCP options/RTT (`MSS 1460`, `WS 7`, `SACK`), HTTP/1.1 → WebSocket upgrade + unmasked client frame, QUIC v1 Initial + Version Negotiation, DHCP Discover/Offer. Rules: `RULE-DNS-LATENCY`, `RULE-QUIC-VERSION-NEG`, `RULE-WS-UNMASKED-CLIENT` | `Analysis`, `Flows`, `Protocols`, `Topology`, `Diagnostics` |
| `02_tcp_performance_issues.pcap` | 12 | 1 | TCP handshake w/ RFC 7323 Timestamps (`TSval`/`TSecr`), exact retransmission, duplicate ACKs, Zero-Window (`win=0`), PAWS `TSval` regression, RST burst, unanswered HTTP request. Rules: `RULE-HTTP-NO-RESPONSE`, `RULE-TCP-DUP-ACK`, `RULE-TCP-RETRANS`, `RULE-TCP-RST-BURST`, `RULE-TCP-ZERO-WINDOW` | `Seq (TCP)`, `TCP Win`, `Stream (TCP)` (`Parts`), `RST` / `Find` chips |
| `03_dns_troubleshooting.pcap` | 10 | 5 | Fast OK query, slow 320 ms query, `NXDOMAIN` error, EDNS0 + low-TTL (`5s`) A answer, and DNS-over-TCP. Rules: `RULE-DNS-FAILURE`, `RULE-DNS-LATENCY`, `RULE-DNS-LOW-TTL` | `Reconstructed → DNS`, clickable `Q#` / `R#` jump buttons, `DNS` chip |
| `04_http_and_http2_web.pcap` | 7 | 5 | HTTP/1.1 `200 OK`, `404 Not Found`, `CL/TE` smuggling conflict, unanswered `GET /hang`, plus HTTP/2 connection preface + `SETTINGS` + `HEADERS`. Rules: `RULE-HTTP-CL-TE-CONFLICT`, `RULE-HTTP-ERROR`, `RULE-HTTP-NO-RESPONSE` | `Reconstructed → HTTP` / `H2`, Payload Search (`ArgusLearn` / `0x505249`), `Flows` |
| `05_tls_and_websocket.pcap` | 6 | 2 | 802.1Q VLAN tags (`100`, `200`), TLS 1.3 ClientHello (`secure.example.test`) + Fatal `handshake_failure` Alert, WebSocket upgrade (`101`), masked client text (`hello`), server reply (`pong`). Rules: `RULE-TLS-ALERT`, `RULE-TLS-INCOMPLETE-HANDSHAKE` | `Reconstructed → TLS` / `WS`, `Inspector → Fields` (click any span to highlight Hex!), `TLS` chip |
| `06_lan_arp_dhcp_icmp.pcap` | 10 | 4 | Normal ARP request/reply + conflicting ARP reply (`192.168.10.1`), full DHCP DORA (`Discover`/`Offer`/`Request`/`ACK`), ICMP Echo Request/Reply, ICMP Destination Unreachable (Frag Needed, MTU 1400). Rules: `RULE-ARP-CONFLICT`, `RULE-ICMP-ERROR` | `Topology`, `Reconstructed → ARP`, `Service Map`, `Diagnostics` |
| `07_fragmentation_and_malformed.pcapng` | 4 | 3 | PCAPNG nanosecond capture with fragmented IPv4 UDP datagram, invalid IPv4 header checksum, and truncated 10-byte Ethernet frame. Rules: `RULE-IP-BAD-CHECKSUM`, `RULE-IP-FRAGMENTATION`, `RULE-MALFORMED-HEADER` | `Diagnostics` (`ReplayManifest` / `CoverageGaps`), `Bad` chip, Hex view |
| `08_compare_baseline_a.pcap` | 5 | 2 | Clean baseline capture (fast DNS + healthy TCP 3-way handshake, 0 findings) for diff practice | `Diff` tab baseline (A) |
| `08_compare_changed_b.pcap` | 8 | 3 | Degraded comparison capture (slow low-TTL DNS, new ARP conflict, new host `10.9.1.99` TLS + RST burst). Rules: `RULE-ARP-CONFLICT`, `RULE-DNS-LATENCY`, `RULE-DNS-LOW-TTL`, `RULE-TCP-RST-BURST`, `RULE-TLS-INCOMPLETE-HANDSHAKE` | `Diff` tab compare (B) |
| `09_tls_keylog_demo.pcapng` | 7 | 1 | Encrypted TLS 1.3 `AES-128-GCM` session (`demo-tls.argus.test`) paired with `09_tls_keylog_demo.keylog` (0 decrypted records without keylog; 2 decrypted HTTP messages with keylog — lab/experimental) | `Capture` tab → TLS Keylog, `Reconstructed → TLS`, `--keylog` |

## Additional Loadable & Reference Files

| File | Purpose | How to Use |
|---|---|---|
| `09_tls_keylog_demo.keylog` | Synthetic NSS `SSLKEYLOGFILE` matching `09_tls_keylog_demo.pcapng` (NOT real secrets) | Open `09_tls_keylog_demo.pcapng`, then load this file in **Capture → TLS Keylog** (or pass `--keylog` on CLI) to see `[TLS-DEC]` plaintext in **Reconstructed** |
| `filters_cheatsheet.txt` | Verified display-filter expressions and ASCII / `0x...` hex payload-search queries mapped to the examples | Copy/paste into the **Analysis** Filters (`Ctrl+F`) or Payload Search box |
| `mcp_config.example.json` | Ready-to-paste stdio MCP client config for `argus --mcp` | Paste into your MCP client's config file (set `command` to full path of `argus.exe` / `argus` if not on `PATH`) |
| `ui_prefs.sample.json` | Sample `UiPrefs` JSON with curated `saved_filters` presets (zero API keys) | Copy to `%APPDATA%\Argus\ui_prefs.json` (Windows) or `.argus/ui_prefs.json` (POSIX) to preload starter filter presets |

## Quick CLI Walkthrough

```powershell
# Analyze the starter mixed-protocol capture as deterministic JSON
argus.exe examples\01_basics_mixed_protocols.pcap

# Decrypt the TLS 1.3 demo capture using the matching synthetic keylog
argus.exe --keylog examples\09_tls_keylog_demo.keylog examples\09_tls_keylog_demo.pcapng

# Compare the paired Diff examples from the CLI
argus.exe --diff examples\08_compare_baseline_a.pcap examples\08_compare_changed_b.pcap
```

See **Docs → 9. Tutorial & Examples** inside the ARGUS desktop app for the full step-by-step guide.
