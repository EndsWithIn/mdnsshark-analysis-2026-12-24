import struct
from collections import Counter, defaultdict

import os
PATH = "mDNSShark-2026-12-24-082719.pcap"
if not os.path.exists(PATH):
    PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), PATH)
data = open(PATH, "rb").read()
if data[:4] == b"\xd4\xc3\xb2\xa1":
    endian, nano = "<", False
elif data[:4] == b"\xa1\xb2\xc3\xd4":
    endian, nano = ">", False
elif data[:4] == b"\x4d\x3c\xb2\xa1":
    endian, nano = "<", True
else:
    endian, nano = ">", True
off = 24

def read_name(payload, p):
    labels = []
    jumped = False
    end = p
    cnt = 0
    while p < len(payload) and cnt < 60:
        l = payload[p]
        if l == 0:
            p += 1
            break
        if l & 0xC0 == 0xC0:
            if not jumped:
                end = p + 2
            ptr = ((l & 0x3F) << 8) | payload[p + 1]
            if ptr >= p:
                break
            p = ptr
            jumped = True
            cnt += 1
            continue
        labels.append(payload[p + 1:p + 1 + l].decode("latin1", "replace"))
        p += 1 + l
        cnt += 1
    return ".".join(labels), (end if jumped else p)

RECS = defaultdict(Counter)
for_target = "mdnssharklnp"

while off + 16 <= len(data):
    _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]
    off += incl
    if not pkt or (pkt[0] >> 4) != 4:
        continue
    ihl = (pkt[0] & 0x0F) * 4
    tot = struct.unpack(">H", pkt[2:4])[0]
    if pkt[9] != 17:
        continue
    sp, dp = struct.unpack(">HH", pkt[ihl:ihl + 4])
    if 5353 not in (sp, dp):
        continue
    ulen = struct.unpack(">H", pkt[ihl + 4:ihl + 6])[0]
    m = pkt[ihl + 8:ihl + max(ulen, 8)]
    if len(m) < 12:
        continue
    _, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", m[:12])
    p = 12
    for _ in range(qd):
        _, p = read_name(m, p)
        p += 4
    for _ in range(an + ns + ar):
        nm, p = read_name(m, p)
        if p + 10 > len(m):
            break
        rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", m[p:p + 10])
        p += 10
        rd = m[p:p + rdlen]
        rp = p
        p += rdlen
        if rtype == 16:  # TXT
            vals = []
            i = 0
            while i < len(rd):
                ln = rd[i]
                vals.append(rd[i + 1:i + 1 + ln].decode("latin1", "replace"))
                i += 1 + ln
            RECS[(nm, "TXT")]["; ".join(v for v in vals if v)] += 1
        elif rtype == 12:  # PTR
            cn, _ = read_name(m, rp)
            RECS[(nm, "PTR")][cn] += 1
        elif rtype == 33 and rdlen >= 6:  # SRV
            prio, w, port = struct.unpack(">HHH", rd[:6])
            tgt, _ = read_name(m, rp + 6)
            RECS[(nm, "SRV")][f"{tgt}:{port} (prio {prio} w {w})"] += 1
        elif rtype == 1 and rdlen == 4:
            RECS[(nm, "A")][".".join(str(x) for x in rd)] += 1
        elif rtype == 28 and rdlen == 16:
            g = [struct.unpack(">H", rd[i:i + 2])[0] for i in range(0, 16, 2)]
            RECS[(nm, "AAAA")][":".join("%x" % x for x in g)] += 1

hits = {k: v for k, v in RECS.items() if for_target in k[0].lower() or any(for_target in x.lower() for x in v)}
print(f"{len(hits)} name/type entries matching '{for_target}'\n")
for (nm, rt), vals in sorted(hits.items()):
    for val, c in vals.most_common():
        print(f"[{rt:4s}] {nm}  x{c}")
        print(f"        {val}")
