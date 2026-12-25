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

b46 = Counter()   # proto/port breakdown of packets sourced from 192.168.1.46
b100 = Counter()  # same for 100.64.0.1
b100_dst = Counter()
b46_dst = Counter()

while off + 16 <= len(data):
    _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]; off += incl
    if not pkt or (pkt[0] >> 4) != 4: continue
    ihl = (pkt[0] & 0x0F) * 4
    proto = pkt[9]
    src, dst = ip4(pkt[12:16]), ip4(pkt[16:20])
    key = f"proto{proto}"
    if proto == 6:
        sp, dp = struct.unpack(">HH", pkt[ihl:ihl + 4])
        key = f"TCP :{dp}"
    elif proto == 17:
        sp, dp = struct.unpack(">HH", pkt[ihl:ihl + 4])
        key = f"UDP :{dp}"
    if src == "192.168.1.46":
        b46[key] += 1
        b46_dst[dst] += 1
    if src == "100.64.0.1":
        b100[key] += 1
        b100_dst[dst] += 1

print("192.168.1.46 (Wi-Fi addr) sent:")
for k, c in b46.most_common(): print("  ", k, c)
print("  dst:", dict(b46_dst))

print("\n100.64.0.1 (tunnel/CGNAT addr) sent:")
for k, c in b100.most_common(12): print("  ", k, c)
print("  top dst:", b100_dst.most_common(8))
print("  distinct dsts:", len(b100_dst))
print("  192.168.1.0/24 dsts:", sum(c for d, c in b100_dst.items() if d.startswith("192.168.1.")))
