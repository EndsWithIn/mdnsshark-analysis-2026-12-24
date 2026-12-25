# mDNSShark capture analysis

`mDNSShark-2026-12-24-082719.pcap` — RAW IP (linktype 101), 51 627 packets, 33.3 MB, 82.2 s.
Stdlib-only Python. Run any script with the project root as the working directory
(`run` with `analysis/summary.py` etc.); each script looks for the pcap in the cwd first and
falls back to its own folder (`analysis/`), so it works either way.

*Sanity check:* `summary.py` should print `packets=51627  bytes=33330396  span=82.2s`
(`arp-icmp.py` also prints `first packet epoch: 1798235798`). If either differs, the file changed.

**Hosts:** `192.168.1.46` / `fe80::1406:4ada:5a8f:fe8f` = the iPhone (`iPhone.local`);
`192.168.1.246` = `localhost.local`, Samsung TV `LS03F_PM` + SmartThings hub + Thread BorderRouter + Spotify;
`100.64.0.1` = carrier gateway carrying the TCP/ICMP traffic; `192.168.1.12` = third mDNS speaker.

**Scripts**

| Script | What it shows |
|---|---|
| `summary` | Everything: protocols, talkers, ports, DNS, mDNS names, watched services, per-source answered vs no-answer questions |
| `service-check` | Phone-screenshot services: `_apple-midi` present, `_flametouch` / `169.254.233.1` absent |
| `mdns-hosts` | Hostnames → IPs, mDNS senders, TXT/SRV, `_apple-midi` asked by `.46` only, never answered |
| `mdns-txt` | The two `_mdnssharklnp` instances on ports 57278/57279 → `iPhone.local` |
| `addrs` | IPv4 sources, LAN SYN sweep, multicast destinations |
| `lan-scan` | SYN sweep of `192.168.1.246` (12 ports, no SYN-ACK) and `.2`–`.254` port 80 |
| `tcp-health` | Unanswered SYNs, RSTs, longest flows (APNs 5223, `17.253.83.151` ~30 MB) |
| `arp-icmp` | No ARP layer; 20 ICMP port-unreachables from `100.64.0.1` |
| `iface-split` | iPhone Wi-Fi (37 × mDNS) vs tunnel `100.64.0.1` (443/80/5223/…, 285 destinations) |

**Headline result:** the iPhone sends 875 mDNS questions, gets 10 answered, 119 types never answered.
`_apple-midi._udp` is among them — matching the Bonjour screen with no instances. The FlameTouch export
(`_flametouch._tcp`, `169.254.233.1`) does not appear in the capture at all.
