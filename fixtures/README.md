# Fixtures

All files in `fixtures/` are **100% synthetic, sanitized test captures** generated from RFC protocol layouts (no real user, host, or production network traffic).

## `mixed_protocols.pcap` (13 packets, classic PCAP LE)

Exercises ARGUS's core dissectors and rules in one tiny trace:

- **DNS** (`example.test`): query + 250 ms delayed response (`RULE-DNS-LATENCY`)
- **TCP options & RTT**: 3-way handshake with MSS `1460`, Window Scale `7`, SACK Permitted, and `18.5 ms` SYN→SYN-ACK RTT
- **HTTP/1.1 & WebSocket (RFC 6455)**: `GET /ws` upgrade (`101 Switching Protocols`), server text frame (`hello`), and intentionally unmasked client text frame (`hi`, triggers `RULE-WS-UNMASKED-CLIENT`)
- **QUIC (RFC 9000)**: v1 Initial long header + Version Negotiation packet (`RULE-QUIC-VERSION-NEG`)
- **DHCP**: Discover + Offer (`10.20.0.50`, hostname `lab-host`, lease `3600 s`)

Verify with:

```powershell
.\target\argus.exe .\fixtures\mixed_protocols.pcap
.\scripts\diff_tshark.ps1 .\fixtures\mixed_protocols.pcap
```
