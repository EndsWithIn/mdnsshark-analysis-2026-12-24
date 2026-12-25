import struct, socket, sys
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

_, vmaj, vmin, tz, sf, snap, link = struct.unpack(endian + "IHHiIII", data[:24])
print(f"pcap v{vmaj}.{vmin} snaplen={snap} linktype={link} ({'RAW IP' if link == 101 else 'other'})")

off = 24
n = 0
QQ = defaultdict(Counter)      # src ip -> (qname, qtype)
OWNER = Counter()              # any record owner name, lowercase
PTRT = Counter()               # PTR rdata targets, lowercase


def mdns_qa(payload):
    """Return (questions, record owners, ptr targets) from an mDNS message."""
    qs, owners, ptrs = [], [], []
    if len(payload) < 12:
        return qs, owners, ptrs
    _, _, qd, an, ns, ar = struct.unpack(">HHHHHH", payload[:12])
    p = 12

    def rname(p):
        labels, jumped, end, cnt = [], False, p, 0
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

    try:
        for _ in range(qd):
            qn, p = rname(p)
            qt = struct.unpack(">H", payload[p:p + 2])[0]
            p += 4
            qs.append((qn, qt))
        for _ in range(an + ns + ar):
            nm, p = rname(p)
            if p + 10 > len(payload):
                break
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", payload[p:p + 10])
            p += 10
            rp = p
            p += rdlen
            if nm:
                owners.append(nm)
            if rtype == 12:
                cn, _ = rname(rp)
                if cn:
                    ptrs.append(cn)
    except Exception:
        pass
    return qs, owners, ptrs


proto_counts = Counter()
src_bytes = Counter()
dst_bytes = Counter()
src_pkts = Counter()
dst_pkts = Counter()
udp_ports = Counter()
tcp_ports = Counter()
conv = Counter()
dns_queries = []
mdns_names = Counter()
tcp_payload_bytes = 0
first_ts = last_ts = None
dns_answers = Counter()

def ip4(b):
    return ".".join(str(x) for x in b)

def ip6(b):
    if len(b) != 16:
        return "?".join(str(x) for x in b)
    g = [struct.unpack(">H", b[i:i+2])[0] for i in range(0, 16, 2)]
    # collapse longest run of zeros
    best = (-1, -1)
    i = 0
    while i < 8:
        if g[i] == 0:
            j = i
            while j < 8 and g[j] == 0:
                j += 1
            if j - i > best[1] - best[0]:
                best = (i, j)
            i = j
        else:
            i += 1
    if best[1] - best[0] > 1:
        head = ":".join("%x" % x for x in g[:best[0]])
        tail = ":".join("%x" % x for x in g[best[1]:])
        return head + "::" + tail
    return ":".join("%x" % x for x in g)

def clean_name(s):
    if not s or len(s) > 253:
        return False
    return all(32 <= ord(c) < 127 and c not in ' \\"' for c in s) and all(s.split("."))

def parse_dns(payload, off):
    names = []
    try:
        tid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", payload[:12])
    except Exception:
        return names, []
    p = 12
    def read_name(p):
        labels = []
        jumped = False
        end = p
        cnt = 0
        while True:
            if p >= len(payload) or cnt > 40:
                break
            l = payload[p]
            if l == 0:
                p += 1
                break
            if l & 0xC0 == 0xC0:
                if not jumped:
                    end = p + 2
                pointer = ((l & 0x3F) << 8) | payload[p + 1]
                p = pointer
                jumped = True
                cnt += 1
                continue
            labels.append(payload[p + 1:p + 1 + l].decode("latin1", "replace"))
            p += 1 + l
            cnt += 1
        return ".".join(labels), (end if jumped else p)
    qnames = []
    for _ in range(qd):
        nm, p = read_name(p)
        if nm:
            names.append(nm)
        qtype = qclass = None
        if p + 4 <= len(payload):
            qtype, qclass = struct.unpack(">HH", payload[p:p + 4])
            p += 4
    # answers (best effort)
    ans = []
    for _ in range(an):
        nm, p = read_name(p)
        if p + 10 > len(payload):
            break
        rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", payload[p:p + 10])
        p += 10
        rdata = payload[p:p + rdlen]
        if rtype == 1 and rdlen == 4:
            ans.append((nm or "?", ip4(rdata)))
        elif rtype == 28 and rdlen == 16:
            ans.append((nm or "?", ip6(rdata)))
        elif rtype == 12:
            cn, _ = read_name(p)
            ans.append((nm or "?", cn))
        p += rdlen
    return names, ans

while off + 16 <= len(data):
    ts_sec, ts_sub, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]
    off += incl
    if incl != orig:
        pass
    n += 1
    t = ts_sec + ts_sub / (1e9 if nano else 1e6)
    if first_ts is None:
        first_ts = t
    last_ts = t
    if not pkt:
        continue
    v = pkt[0] >> 4
    try:
        if v == 4:
            ihl = (pkt[0] & 0x0F) * 4
            tot, ident, fl, ttl, proto = struct.unpack(">HHHBB", pkt[2:10])
            src, dst = ip4(pkt[12:16]), ip4(pkt[16:20])
            frag = struct.unpack(">H", pkt[6:8])[0] & 0x1FFF
            l4 = ihl
            plen = tot - ihl
            if frag:
                proto_counts["IPv4 fragment"] += 1
                continue
        elif v == 6:
            nh = pkt[6]
            src, dst = ip6(pkt[8:24]), ip6(pkt[24:40])
            l4 = 40
            plen = struct.unpack(">H", pkt[4:6])[0]
            while nh in (0, 43, 60):
                nh = pkt[l4]
                l4 += (pkt[l4 + 1] + 1) * 8
            proto = nh
            if nh == 44:
                proto_counts["IPv6 fragment"] += 1
                continue
        else:
            proto_counts[f"non-IP v{v}"] += 1
            continue
    except Exception:
        proto_counts["parse error"] += 1
        continue

    if proto == 6:
        proto_counts["TCP"] += 1
        try:
            sport, dport, seq, ack = struct.unpack(">HHII", pkt[l4:l4 + 12])
            doff = (pkt[l4 + 12] >> 4) * 4
            payload = pkt[l4 + doff:l4 + plen] if plen > doff else b""
        except Exception:
            continue
        tcp_ports[sport] += 1
        tcp_ports[dport] += 1
        tcp_payload_bytes += len(payload)
        if payload and (sport == 53 or dport == 53) and len(payload) >= 12:
            # only a single-packet query (no handshake reassembly here)
            qd, an, ns, ar = struct.unpack(">HHHH", payload[4:12])
            if qd == 1 and an == 0 and ns == 0 and ar == 0:
                names, ans = parse_dns(payload, tcp_ports)
                for x in names:
                    if clean_name(x):
                        dns_queries.append((x, "tcp"))
    elif proto == 17:
        proto_counts["UDP"] += 1
        try:
            sport, dport, ulen, csum = struct.unpack(">HHHH", pkt[l4:l4 + 8])
            payload = pkt[l4 + 8:l4 + max(ulen, 8)]
        except Exception:
            continue
        udp_ports[sport] += 1
        udp_ports[dport] += 1
        if 5353 in (sport, dport):
            qs, owners, ptrs = mdns_qa(payload)
            for qn, qt in qs:
                if qn:
                    QQ[src][(qn.lower(), qt)] += 1
            for o in owners:
                OWNER[o.lower()] += 1
            for t in ptrs:
                PTRT[t.lower()] += 1
        if 53 in (sport, dport) or 5353 in (sport, dport):
            names, ans = parse_dns(payload, off)
            for x in names:
                if not clean_name(x):
                    continue
                if 5353 in (sport, dport):
                    mdns_names[x] += 1
                else:
                    dns_queries.append((x, "udp"))
            for a in ans:
                if clean_name(a[0]):
                    dns_answers[a[1]] += 1
    elif proto == 1:
        proto_counts["ICMP"] += 1
    elif proto == 58:
        proto_counts["ICMPv6"] += 1
    else:
        proto_counts[f"IP proto {proto}"] += 1

    src_bytes[src] += incl
    dst_bytes[dst] += incl
    src_pkts[src] += 1
    dst_pkts[dst] += 1
    a, b = (src, dst) if src < dst else (dst, src)
    conv[(a, b)] += incl

print(f"\npackets={n}  bytes={len(data)}  span={last_ts - first_ts:.1f}s")
print("\nProtocols:", dict(proto_counts.most_common()))

print("\nTop sources (bytes / packets):")
for k, v in src_bytes.most_common(10):
    print(f"  {k:40s} {v:>10d} B  {src_pkts[k]:>5d} pkt")
print("\nTop destinations (bytes / packets):")
for k, v in dst_bytes.most_common(10):
    print(f"  {k:40s} {v:>10d} B  {dst_pkts[k]:>5d} pkt")

print("\nTop conversations:")
for (a, b), v in conv.most_common(10):
    print(f"  {a} <-> {b}  {v} B")

print("\nTop TCP ports:", dict(tcp_ports.most_common(10)))
print("Top UDP ports:", dict(udp_ports.most_common(10)))
print(f"TCP payload bytes (total): {tcp_payload_bytes}")

dq = Counter(x for x, _ in dns_queries)
print(f"\nDNS queries: {len(dns_queries)} ({len(dq)} unique)")
for k, v in dq.most_common(25):
    print(f"  {k} x{v}")
print(f"\nDNS answers resolved: {len(dns_answers)} records, {len(set(dns_answers))} distinct IPs")
for k, v in dns_answers.most_common(15):
    print(f"  {k} x{v}")
print(f"\nmDNS names seen: {len(mdns_names)}")
for k, v in mdns_names.most_common(25):
    print(f"  {k} x{v}")

WATCH = ("_apple-midi", "_flametouch", "_airplay", "_googlecast", "_spotify-connect",
         "_matter", "_meshcop", "_smartthings", "_mdnssharklnp", "_companion-link")
print("\nWatched services:")
for w in WATCH:
    hits = {k: v for k, v in mdns_names.items() if w in k}
    if hits:
        print(f"  {w:20s} x{sum(hits.values())}")
        for k, v in sorted(hits.items()):
            print(f"      {k} x{v}")
    else:
        print(f"  {w:20s} not seen")

QT = {12: "PTR", 1: "A", 28: "AAAA", 33: "SRV", 16: "TXT", 47: "NSEC", 255: "ANY"}
print("\nmDNS queries by source (answered vs no answer):")
for src in sorted(QQ, key=lambda s: -sum(QQ[s].values())):
    ans, noans = [], []
    for (qn, qt), c in QQ[src].items():
        if qn.startswith("_"):
            hit = (qn in OWNER) or any(qn in t for t in PTRT)
        else:
            hit = qn in OWNER
        (ans if hit else noans).append((qn, qt, c))
    print(f"  {src}: {sum(QQ[src].values())} questions, {len(ans)} answered, {len(noans)} no answer")
    for qn, qt, c in sorted(ans, key=lambda x: (-x[2], x[0])):
        print(f"      answered  {qn} ({QT.get(qt, qt)}) x{c}")
    if len(noans) <= 12:
        for qn, qt, c in sorted(noans, key=lambda x: (-x[2], x[0])):
            print(f"      NO ANSWER {qn} ({QT.get(qt, qt)}) x{c}")
    else:
        print(f"      (+{len(noans)} types with no answer:)")
        for qn, qt, c in sorted(noans, key=lambda x: (-x[2], x[0])):
            print(f"      NO ANSWER {qn} ({QT.get(qt, qt)}) x{c}")
