import struct
from collections import Counter, defaultdict

import os
PATH = "mDNSShark-2026-12-24-082719.pcap"
if not os.path.exists(PATH):
    PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), PATH)
data = open(PATH, "rb").read()
endian, nano = ("<", False) if data[:4] == b"\xd4\xc3\xb2\xa1" else ("<", True)
if data[:4] == b"\xa1\xb2\xc3\xd4":
    endian, nano = ">", False
off = 24
ip4 = lambda b: ".".join(str(x) for x in b)

lan_ports = defaultdict(Counter)   # dst -> port -> syn count
answered = defaultdict(set)        # dst -> ports that got SYN-ACK
silent = defaultdict(set)
syn = Counter()
synack = Counter()
rst_from = Counter()

while off + 16 <= len(data):
    _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]; off += incl
    if not pkt or (pkt[0] >> 4) != 4: continue
    ihl = (pkt[0] & 0x0F) * 4
    tot = struct.unpack(">H", pkt[2:4])[0]
    if pkt[9] != 6: continue
    src, dst = ip4(pkt[12:16]), ip4(pkt[16:20])
    sport, dport = struct.unpack(">HH", pkt[ihl:ihl + 4])
    flags = pkt[ihl + 13]
    k = (src, sport, dst, dport)
    if flags & 0x02 and not flags & 0x10:
        syn[k] += 1
    if (flags & 0x12) == 0x12:
        synack[(dst, dport, src, sport)] += 1
    if flags & 0x04:
        rst_from[(src, sport)] += 1

for (s, sp, d, dp), c in syn.items():
    if d.startswith(("192.168.", "10.", "172.16.", "224.", "239.")) or d.endswith(".255"):
        lan_ports[d][dp] += c
        if synack.get((d, dp, s, sp), 0):
            answered[d].add(dp)
        else:
            silent[d].add(dp)

print("LAN/private destinations contacted (TCP SYN):")
for d, ports in sorted(lan_ports.items(), key=lambda x: -sum(x[1].values())):
    print(f"  {d}: {len(ports)} ports, {sum(ports.values())} SYNs")
    print("     ports:", ", ".join(str(p) for p, _ in ports.most_common()))
    print("     got SYN-ACK:", sorted(answered[d]) or "none")
    print("     no reply:", sorted(silent[d] - answered[d]) or "none")

print("\nRSTs sent FROM private hosts:")
for (s, p), c in rst_from.most_common(12):
    if s.startswith("192.168."):
        print(f"  {s}:{p} x{c}")
