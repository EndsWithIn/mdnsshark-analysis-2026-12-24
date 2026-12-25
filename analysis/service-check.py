import struct, re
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

# 1) Raw byte search for the services seen in the phone screenshots / exports
NEEDLES = [b"flametouch", b"apple-midi", b"AppleMIDI", b"mitm", b"midi"]
raw_hits = Counter()
for nd in NEEDLES:
    raw_hits[nd.decode()] = len(re.findall(re.escape(nd), data, re.I))

# 2) Walk mDNS packets: collect browsed service types and all instance names
off = 24
svc_types = Counter()
instances = Counter()
flame_ip = b"\xa9\xfe\xe9\x01"   # 169.254.233.1
ll_hits = 0

def read_name(m, p):
    labels, jumped, end, cnt = [], False, p, 0
    while p < len(m) and cnt < 60:
        l = m[p]
        if l == 0: p += 1; break
        if l & 0xC0 == 0xC0:
            if not jumped: end = p + 2
            ptr = ((l & 0x3F) << 8) | m[p + 1]
            if ptr >= p: break
            p = ptr; jumped = True; cnt += 1; continue
        labels.append(m[p + 1:p + 1 + l].decode("latin1", "replace"))
        p += 1 + l; cnt += 1
    return ".".join(labels), (end if jumped else p)

while off + 16 <= len(data):
    _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]; off += incl
    if len(pkt) < 20 or (pkt[0] >> 4) != 4 or pkt[9] != 17: continue
    ihl = (pkt[0] & 0x0F) * 4
    sp, dp = struct.unpack(">HH", pkt[ihl:ihl + 4])
    if 5353 not in (sp, dp): continue
    ulen = struct.unpack(">H", pkt[ihl + 4:ihl + 6])[0]
    m = pkt[ihl + 8:ihl + max(ulen, 8)]
    if flame_ip in m: ll_hits += 1
    if len(m) < 12: continue
    _, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", m[:12])
    p = 12
    for _ in range(qd):
        nm, p = read_name(m, p); p += 4
        if nm.startswith("_"): svc_types["Q " + nm] += 1
    for _ in range(an + ns + ar):
        nm, p = read_name(m, p)
        if p + 10 > len(m): break
        rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", m[p:p + 10])
        p += 10; rd = m[p:p + rdlen]; p += rdlen
        if nm.startswith("_"): svc_types["PTR/RR " + nm] += 1
        if rtype == 12:
            cn, _ = read_name(m, p - rdlen)
            instances[cn] += 1
        if rtype == 1 and rdlen == 4 and rd == flame_ip:
            instances["A 169.254.233.1 -> " + nm] += 1

print("raw-byte hits in whole pcap:", dict(raw_hits))
print("mDNS packets containing 169.254.233.1:", ll_hits)
print("\nService types referenced (queries + records):")
for k, v in sorted(svc_types.items()):
    print(f"  {k:45s} x{v}")
print("\nAll PTR -> instance names seen:")
for k, v in instances.most_common():
    print(f"  x{v:3d}  {k}")
