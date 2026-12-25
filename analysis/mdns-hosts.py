import struct
from collections import defaultdict, Counter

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

def read_name(m, p):
    labels, jumped, end, cnt = [], False, p, 0
    while p < len(m) and cnt < 60:
        l = m[p]
        if l == 0:
            p += 1; break
        if l & 0xC0 == 0xC0:
            if not jumped: end = p + 2
            ptr = ((l & 0x3F) << 8) | m[p + 1]
            if ptr >= p: break
            p = ptr; jumped = True; cnt += 1; continue
        labels.append(m[p + 1:p + 1 + l].decode("latin1", "replace"))
        p += 1 + l; cnt += 1
    return ".".join(labels), (end if jumped else p)

host_ip = defaultdict(Counter)   # hostname -> ip (from the packet whose src sent the record)
src_of = defaultdict(Counter)
allrec = defaultdict(Counter)
q_askers = defaultdict(Counter)  # src ip -> apple-midi question (name + qtype)
seen_ans = defaultdict(Counter)  # apple-midi owner name -> rtype answered

while off + 16 <= len(data):
    _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]; off += incl
    if not pkt or (pkt[0] >> 4) != 4: continue
    ihl = (pkt[0] & 0x0F) * 4
    if pkt[9] != 17: continue
    sp, dp = struct.unpack(">HH", pkt[ihl:ihl + 4])
    if 5353 not in (sp, dp): continue
    srcip = ".".join(str(x) for x in pkt[12:16])
    ulen = struct.unpack(">H", pkt[ihl + 4:ihl + 6])[0]
    m = pkt[ihl + 8:ihl + max(ulen, 8)]
    if len(m) < 12: continue
    _, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", m[:12])
    p = 12
    for _ in range(qd):
        qn, p = read_name(m, p)
        qtype = struct.unpack(">H", m[p:p + 2])[0]
        p += 4
        if "apple-midi" in qn.lower():
            q_askers[srcip][f"{qn} (qtype {qtype})"] += 1
    for _ in range(an + ns + ar):
        nm, p = read_name(m, p)
        if p + 10 > len(m): break
        rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", m[p:p + 10])
        p += 10; rd = m[p:p + rdlen]; rp = p; p += rdlen
        if "apple-midi" in nm.lower():
            seen_ans[f"{nm} (rtype {rtype})"]["x"] += 1
            if rtype == 1 and rdlen == 4:
                print(f"  A for {nm} -> {'.'.join(str(x) for x in rd)}")
            elif rtype == 33 and rdlen >= 6:
                tgt, _ = read_name(m, rp + 6)
                port = struct.unpack(">H", rd[4:6])[0]
                print(f"  SRV for {nm} -> {tgt}:{port}")
            elif rtype == 16:
                i = 0; vals = []
                while i < len(rd):
                    ln = rd[i]; vals.append(rd[i + 1:i + 1 + ln].decode("latin1", "replace")); i += 1 + ln
                print(f"  TXT for {nm} -> {vals}")
        if rtype == 12:
            cn, _ = read_name(m, rp)
            if "apple-midi" in cn.lower():
                seen_ans[f"PTR {nm} -> {cn} (rtype 12)"]["x"] += 1
        if rtype == 1 and rdlen == 4:
            host_ip[nm][np_ip := ".".join(str(x) for x in rd)] += 1
            src_of[srcip][nm] += 1
            allrec[nm]["A"] += 1
        elif rtype == 28 and rdlen == 16:
            g = [struct.unpack(">H", rd[i:i + 2])[0] for i in range(0, 16, 2)]
            host_ip[nm][":".join("%x" % x for x in g)] += 1
            src_of[srcip][nm] += 1
            allrec[nm]["AAAA"] += 1
        elif rtype == 16:
            i = 0; vals = []
            while i < len(rd):
                ln = rd[i]; vals.append(rd[i + 1:i + 1 + ln].decode("latin1", "replace")); i += 1 + ln
            allrec[nm]["TXT:" + "; ".join(vals)] += 1
        elif rtype == 33 and rdlen >= 6:
            prio, w, port = struct.unpack(">HHH", rd[:6])
            tgt, _ = read_name(m, rp + 6)
            allrec[nm][f"SRV->{tgt}:{port}"] += 1

print("--- A/AAAA by host name ---")
for nm, ips in sorted(host_ip.items()):
    print(f"  {nm}: {dict(ips)}")

print("\n--- non-local names containing 192.168.1.46 / .246 ---")
for nm, ips in host_ip.items():
    if "192.168.1.46" in ips or "192.168.1.246" in ips:
        print(f"  {nm} -> {dict(ips)}")

print("\n--- sender IPs of mDNS packets ---")
for s, names in sorted(src_of.items(), key=lambda x: -sum(x[1].values())):
    print(f"  {s}: {sum(names.values())} records, hosts={list(names)[:6]}")

print("\n--- interesting TXT/SRV ---")
for nm, recs in allrec.items():
    for k in recs:
        if k.startswith("TXT") or k.startswith("SRV"):
            if any(t in nm.lower() for t in ("googlecast", "airplay", "spotify", "matter", "meshcop", "smartthings", "mdnsshark", "iphone", "raop", "companion")):
                print(f"  {nm}  [{k}] x{recs[k]}")

print("\n--- _apple-midi: who asked ---")
if not q_askers:
    print("  no questions for _apple-midi")
for s, names in sorted(q_askers.items(), key=lambda x: -sum(x[1].values())):
    print(f"  asked by {s}: {sum(names.values())} question(s)")
    for k, c in names.most_common():
        print(f"      {k} x{c}")

print("\n--- _apple-midi: what was answered (any packet) ---")
if not seen_ans:
    print("  no A/AAAA/SRV/TXT/PTR records for any apple-midi name")
for nm, recs in sorted(seen_ans.items(), key=lambda x: -x[1]["x"]):
    print(f"  {nm}  x{recs['x']}")
