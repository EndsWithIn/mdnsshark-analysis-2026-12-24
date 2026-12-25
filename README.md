# mDNSShark capture analysis — 2026-12-24

Analysis of `analysis/mDNSShark-2026-12-24-082719.pcap` (RAW IP, linktype 101, 51 627 packets,
33.3 MB, 82.2 s). Stdlib-only Python; every script is in [`analysis/`](analysis) and finds the
capture either in the working directory or beside itself.

**Headline:** the iPhone (`iPhone.local`, `192.168.1.46` / `fe80::1406:4ada:5a8f:fe8f`) sends 875 mDNS
questions and gets 10 answered — 119 service types never answer. `_apple-midi._udp` is one of them,
matching the Bonjour screen with no instances. The FlameTouch export (`_flametouch._tcp`, `169.254.233.1`)
does not appear in the capture at all.

*Sanity check:* `analysis/summary.py` should print `packets=51627  bytes=33330396  span=82.2s`;
`analysis/arp-icmp.py` prints `first packet epoch: 1798235798`.

| Script | What it shows |
|---|---|
| `analysis/summary.py` | Protocols, talkers, ports, DNS, mDNS names, watched services, per-source answered vs no-answer questions |
| `analysis/service-check.py` | Phone-screenshot services: `_apple-midi` present, `_flametouch` / `169.254.233.1` absent |
| `analysis/mdns-hosts.py` | Hostnames → IPs, mDNS senders, TXT/SRV, `_apple-midi` asked by `.46` only, never answered |
| `analysis/mdns-txt.py` | The two `_mdnssharklnp` instances on ports 57278/57279 → `iPhone.local` |
| `analysis/addrs.py` | IPv4 sources, LAN SYN sweep, multicast destinations |
| `analysis/lan-scan.py` | SYN sweep of `192.168.1.246` (12 ports, no SYN-ACK) and `.2`–`.254` port 80 |
| `analysis/tcp-health.py` | Unanswered SYNs, RSTs, longest flows (APNs 5223, `17.253.83.151` ~30 MB) |
| `analysis/arp-icmp.py` | No ARP layer; 20 ICMP port-unreachables from `100.64.0.1` |
| `analysis/iface-split.py` | iPhone Wi-Fi (37 × mDNS) vs tunnel `100.64.0.1` (443/80/5223/…, 285 destinations) |

Full script notes are in [`analysis/README.md`](analysis/README.md).

## Verify the capture

```sh
sha256sum -c SHA256SUMS
# mDNSShark-2026-12-24-082719.pcap: OK
```

`SHA256SUMS` covers `mDNSShark-2026-12-24-082719.pcap` (`b947eb6f…255ec8`, 33,330,396 bytes) — the same
file as `analysis/mDNSShark-2026-12-24-082719.pcap` and the asset on the `v0.1.0` release, so either copy
verifies against it.

## Release convention

`v0.1.0` is published and its tag never moves. Any later change (scripts, docs, a new capture) goes into
a new commit on `main` and ships as a new tag — `v0.1.1`, `v0.1.2`, … — with its own release. The capture
and its checksum stay as they are; a changed capture gets its own file name and a new `SHA256SUMS` entry.
