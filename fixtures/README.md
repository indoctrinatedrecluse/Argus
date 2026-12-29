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

## `tcp_anomalies.pcap` (12 packets, classic PCAP LE)

- 3-way TCP handshake with RFC 7323 Timestamps (`TSval`/`TSecr`)
- Exact segment retransmission + duplicate ACKs
- TCP Zero-Window (`win=0`)
- PAWS `TSval` regression
- TCP RST burst (3 consecutive RST frames)

## `dns_http_arp.pcap` (7 packets, classic PCAP LE)

- Conflicting ARP replies for `192.168.1.1` (`RULE-ARP-CONFLICT`)
- DNS query with EDNS0 OPT record + low-TTL A answer (`ttl=5s`, `RULE-DNS-LOW-TTL`)
- HTTP/1.1 `GET /health` -> `200 OK`
- HTTP/2 client connection preface + `SETTINGS` frame

## `tls_ws_vlan.pcap` (6 packets, classic PCAP LE)

- 802.1Q VLAN tags (`100` and `200`)
- TLS 1.3 ClientHello with SNI (`secure.example.test`) + Fatal `handshake_failure` Alert
- WebSocket RFC 6455 upgrade handshake + masked client text frame (`hello`) + server text frame (`pong`)

## `pcapng_frags.pcapng` (3 packets, PCAPNG LE, ns resolution)

- Fragmented IPv4 UDP datagram (MF=1 offset 0 + MF=0 offset 24) exercising bounded fragment reassembly
- Intentionally truncated 10-byte Ethernet frame exercising malformed/truncated handling
