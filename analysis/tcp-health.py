import struct
from collections import Counter, defaultdict

import os
PATH = "mDNSShark-2026-12-24-082719.pcap"
if not os.path.exists(PATH):
    PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), PATH)
data = open(PATH, "rb").read()
magic = data[:4]
if magic == b"\xd4\xc3\xb2\xa1":
    endian, nano = "<", False
elif magic == b"\xa1\xb2\xc3\xd4":
    endian, nano = ">", False
elif magic == b"\x4d\x3c\xb2\xa1":
    endian, nano = "<", True
else:
    endian, nano = ">", True
off = 24

def ip4(b):
    return ".".join(str(x) for x in b)

seen_syn = Counter()      # (src,sport,dst,dport) -> count
seen_synack = Counter()
rst = Counter()
fin = Counter()
retrans = Counter()       # (src,sport,dst,dport) -> data pkts repeated
last_seq = {}
first_last = {}
flows = defaultdict(lambda: [0, 0])  # (client->server) bytes
t0 = None

n = 0
while off + 16 <= len(data):
    ts_sec, ts_sub, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]
    off += incl
    n += 1
    t = ts_sec + ts_sub / (1e9 if nano else 1e6)
    if t0 is None:
        t0 = t
    if not pkt or (pkt[0] >> 4) != 4:
        continue
    ihl = (pkt[0] & 0x0F) * 4
    tot = struct.unpack(">H", pkt[2:4])[0]
    proto = pkt[9]
    if proto != 6:
        continue
    frag = struct.unpack(">H", pkt[6:8])[0] & 0x1FFF
    if frag:
        continue
    src, dst = ip4(pkt[12:16]), ip4(pkt[16:20])
    try:
        sport, dport, seq, ack = struct.unpack(">HHII", pkt[ihl:ihl + 12])
        doff = (pkt[ihl + 12] >> 4) * 4
        flags = pkt[ihl + 13]
        payload = pkt[ihl + doff:tot]
    except Exception:
        continue
    key = (src, sport, dst, dport)
    if flags & 0x02:
        seen_syn[key] += 1
        if t - t0 > 1e9:
            pass
    if (flags & 0x12) == 0x12:
        seen_synack[key] += 1
    if flags & 0x04:
        rst[key] += 1
    if flags & 0x01:
        fin[key] += 1
    if payload:
        if last_seq.get(key) == seq:
            retrans[key] += 1
        last_seq[key] = seq
    if key not in first_last:
        first_last[key] = [t, t]
    first_last[key][1] = t
    flows[key][0] += len(pkt)

print("total pkts", n)
print("\n--- SYN with no matching SYN-ACK seen in capture ---")
unanswered = []
for k, c in seen_syn.items():
    rev = (k[2], k[3], k[0], k[1])
    if seen_synack.get(rev, 0) == 0:
        unanswered.append((k, c))
print(len(unanswered), "flows")
for k, c in sorted(unanswered, key=lambda x: -x[1])[:15]:
    print(f"  {k[0]}:{k[1]} -> {k[2]}:{k[3]}  syn x{c}")

print("\n--- RSTs ---")
for k, c in rst.most_common(15):
    print(f"  {k[0]}:{k[1]} -> {k[2]}:{k[3]}  rst x{c}")

print("\n--- duplicate-seq (retransmit-looking) data packets ---")
for k, c in retrans.most_common(10):
    print(f"  {k[0]}:{k[1]} -> {k[2]}:{k[3]}  dup x{c}")

print("\n--- longest flows ---")
for k, v in sorted(first_last.items(), key=lambda x: -(x[1][1] - x[1][0]))[:10]:
    dur = v[1] - v[0]
    print(f"  {k[0]}:{k[1]} -> {k[2]}:{k[3]}  {dur:.2f}s  {flows[k][0]} B")

print("\n--- distinct destination ports contacted by 100.64.0.1 ---")
dstports = Counter(k[3] for k in flows if k[0] == "100.64.0.1")
print(dict(dstports.most_common(20)))
