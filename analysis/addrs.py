import struct
from collections import Counter

import os
PATH = "mDNSShark-2026-12-24-082719.pcap"
if not os.path.exists(PATH):
    PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), PATH)
data = open(PATH, "rb").read()
if data[:4] == b"\xd4\xc3\xb2\xa1": endian, nano = "<", False
elif data[:4] == b"\xa1\xb2\xc3\xd4": endian, nano = ">", False
elif data[:4] == b"\x4d\x3c\xb2\xa1": endian, nano = "<", True
else: endian, nano = ">", True
off = 24
ip4 = lambda b: ".".join(str(x) for x in b)

srcs = Counter()
by_src_proto = Counter()
lan_syn_src = Counter()
mdns_src = Counter()
bcast = Counter()

while off + 16 <= len(data):
    _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]; off += incl
    if not pkt or (pkt[0] >> 4) != 4: continue
    ihl = (pkt[0] & 0x0F) * 4
    proto = pkt[9]
    src, dst = ip4(pkt[12:16]), ip4(pkt[16:20])
    srcs[src] += 1
    if proto == 6:
        dp = struct.unpack(">H", pkt[ihl + 2:ihl + 4])[0]
        flags = pkt[ihl + 13]
        if dst.startswith("192.168.1.") and (flags & 0x02):
            lan_syn_src[(src, dst)] += 1
    if proto == 17:
        sp, dp = struct.unpack(">HH", pkt[ihl:ihl + 4])
        if 5353 in (sp, dp):
            mdns_src[src] += 1
    if dst.endswith(".255") or dst.startswith(("224.", "239.")):
        bcast[dst] += 1

print("all IPv4 sources:")
for s, c in srcs.most_common():
    print(f"  {s:20s} {c}")

print("\nLAN SYN sources (src -> dst):", dict(lan_syn_src) or "none")
print("\nmDNS sources:", dict(mdns_src))
print("\nmulticast/broadcast destinations:", dict(bcast))
