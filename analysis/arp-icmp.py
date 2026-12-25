import struct
from collections import Counter, defaultdict

import os
PATH = "mDNSShark-2026-12-24-082719.pcap"
if not os.path.exists(PATH):
    PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), PATH)
data = open(PATH, "rb").read()
if data[:4] == b"\xd4\xc3\xb2\xa1": endian, nano = "<", False
elif data[:4] == b"\xa1\xb2\xc3\xd4": endian, nano = ">", False
elif data[:4] == b"\x4d\x3c\xb2\xa1": endian, nano = "<", True
else: endian, nano = ">", True
_, vmaj, vmin, tz, sf, snap, link = struct.unpack(endian + "IHHiIII", data[:24])
print(f"linktype={link} ({'RAW IP' if link == 101 else 'other - may carry ARP'})")

off = 24
first_ts = None
ip4 = lambda b: ".".join(str(x) for x in b)

icmp_types = Counter()
icmp_echo = Counter()        # (src,dst,type) -> count
icmp_unreach = Counter()     # (reporter -> target) text
icmp_details = []
non_ip = Counter()
arp_like = Counter()
ethertype_hint = Counter()

n = 0
while off + 16 <= len(data):
    ts_sec, ts_sub, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]; off += incl
    n += 1
    if first_ts is None: first_ts = ts_sec

    if len(pkt) < 2:
        continue
    v = pkt[0] >> 4
    if v not in (4, 6):
        # could be ARP (0x0806) - but raw IP capture has no ethernet header. Look anyway.
        non_ip[pkt[:2].hex()] += 1
        continue
    if v == 4:
        ihl = (pkt[0] & 0x0F) * 4
        proto = pkt[9]
        src, dst = ip4(pkt[12:16]), ip4(pkt[16:20])
        tot = struct.unpack(">H", pkt[2:4])[0]
        if proto == 1:
            t = pkt[ihl]
            icmp_types[f"type {t}"] += 1
            if t in (0, 8):  # echo reply / request
                icmp_echo[(src, dst, "reply" if t == 0 else "request")] += 1
            elif t == 3:     # dest unreachable
                code = pkt[ihl + 1]
                # embedded original IP header + 8 bytes
                emb = pkt[ihl + 8:ihl + 8 + 28]
                e_src = ip4(emb[12:16]) if len(emb) >= 20 else "?"
                e_dst = ip4(emb[16:20]) if len(emb) >= 20 else "?"
                e_proto = emb[9] if len(emb) >= 20 else 0
                e_sp = e_dp = None
                if len(emb) >= 24:
                    e_sp, e_dp = struct.unpack(">HH", emb[20:24])
                kind = {0: "net unreach", 1: "host unreach", 3: "port unreach", 4: "frag needed", 9: "net admin prohibited", 10: "host admin prohibited", 13: "admin prohibited"}.get(code, f"code {code}")
                icmp_unreach[f"{src} -> {dst}: {kind} (for {e_proto} {e_src}->{e_dst} {e_sp}->{e_dp})"] += 1
                icmp_details.append((ts_sec, src, dst, kind, e_src, e_dst, e_proto, e_sp, e_dp))
            elif t == 11:
                code = pkt[ihl + 1]
                icmp_unreach[f"{src} -> {dst}: time exceeded code {code}"] += 1

print(f"\ntotal packets: {n}")
print(f"non-IP first-byte values (ARP candidate): {dict(non_ip) or 'none'}")

print("\nICMP type histogram:", dict(icmp_types))
print("\nICMP echo:")
if not icmp_echo:
    print("  (no echo request/reply at all)")
for k, c in icmp_echo.most_common(20):
    print(f"  {k[2]:8s} {k[0]} -> {k[1]}  x{c}")

print("\nICMP unreachable / time-exceeded:")
if not icmp_unreach:
    print("  (none)")
for k, c in icmp_unreach.most_common(20):
    print(f"  {k}  x{c}")

print(f"\nfirst packet epoch: {first_ts}")
