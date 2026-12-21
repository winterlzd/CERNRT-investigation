"""Make offline, process-attributed packet indexes. Does not decrypt application data."""

from frames import BASE, blocks, options, unpack
from collections import Counter, defaultdict
import csv, datetime, hashlib, json, re, ssl, struct, sys


def little(b):
    return int.from_bytes(b, "little")


def big(b):
    return int.from_bytes(b, "big")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def stamp(t):
    return (
        datetime.datetime.fromtimestamp(t / 1e6)
        .astimezone()
        .isoformat(timespec="microseconds")
    )


def table(f, columns, rows):
    with f.open("w", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(columns.split())
        writer.writerows(rows)


def hello(data):
    # Parse the public Server Name extension in a TLS ClientHello.
    if data[:1] != b"\x01" or len(data) < 43:
        return ""
    off = 39 + data[38]
    off += 2 + big(data[off : off + 2])
    off += 1 + data[off]
    off += 2
    while off + 4 <= len(data):
        kind, size = struct.unpack_from("!HH", data, off)
        off += 4
        if kind == 0:
            return data[off + 5 : off + 5 + big(data[off + 3 : off + 5])].decode(
                "ascii", "replace"
            )
        off += size
    return ""


def stream(segments):
    # First contiguous range only. Keep the earliest copy of retransmitted data.
    result = bytearray()
    end = None
    for seq, body in sorted(segments, key=lambda x: x[0]):
        if end is None:
            end = seq
        if seq > end:
            break
        if seq + len(body) > end:
            result.extend(body[end - seq :])
            end = seq + len(body)
    return bytes(result)


def inspect(name):
    links = []
    processes = []
    frames = []
    binary = []
    tls = []
    plain = []
    traffic = defaultdict(list)
    segments = defaultdict(list)
    other = []
    pids = Counter()
    counts = Counter()
    truncated = 0
    path = BASE / (name + ".pcapng")
    certs = [
        ssl.PEM_cert_to_DER_cert((BASE.parent / f"scholar-cert{n}.pem").read_text())
        for n in [1, 2]
    ]
    for k, b in blocks(path):
        if k == 1:
            opts = options(b[8:])
            links.append(
                (
                    little(b[:2]),
                    opts.get(2, b"?").decode(),
                    little(opts.get(9, b"\x06")),
                )
            )
        if k == 0x80000001:
            processes.append(
                (little(b[:4]), options(b[4:]).get(2, b"").decode(errors="replace"))
            )
        if k != 6:
            continue
        counts["packets"] += 1
        num = counts["packets"]
        idx, hi, lo, size, orig = struct.unpack_from("<IIIII", b)
        link, iface, res = links[idx]
        t = round(((hi << 32) | lo) * 1e6 / (10**res))
        truncated += size != orig
        o = options(b[20 + ((size + 3) & ~3) :])
        direc = {1: "in", 2: "out"}.get(little(o.get(2, b"")) & 3, "?")
        pid, proc = processes[little(o[0x8001])] if 0x8001 in o else (-1, "?")
        epid = processes[little(o[0x8003])][0] if 0x8003 in o else -1
        owner = pid if pid > 0 else epid
        pids[owner] += 1
        d = unpack(b[20 : 20 + size], link)
        if not d:
            other.append(num)
            continue
        src, spt, dst, dpt, proto, seq, flags, payload = d
        local, lp, peer, rp = (
            (src, spt, dst, dpt) if direc == "out" else (dst, dpt, src, spt)
        )
        trans = "tcp" if proto == 6 else "udp"
        flow = (owner, local, lp, peer, rp, trans)
        traffic[flow].append((num, t, direc, len(payload), orig))
        counts[trans] += 1
        frames.append(
            (
                num,
                stamp(t),
                t,
                pid,
                epid,
                iface,
                direc,
                trans,
                src,
                spt,
                dst,
                dpt,
                seq,
                flags,
                len(payload),
                orig,
            )
        )
        if not payload:
            continue
        if proto == 6:
            segments[flow, direc].append((seq, payload))
        if (
            rp == 80
            and len(payload) >= 16
            and payload[:1] == b"\xa1"
            and little(payload[10:14]) == len(payload) - 16
        ):
            binary.append(
                [
                    num,
                    stamp(t),
                    owner,
                    peer,
                    lp,
                    direc,
                    len(payload),
                    payload[:2].hex(),
                    big(payload[2:6]),
                    big(payload[6:8]),
                    little(payload[10:14]),
                    sha(payload),
                ]
            )
    flows = []
    for flow, v in traffic.items():
        flows.append(
            [
                *flow,
                stamp(v[0][1]),
                stamp(v[-1][1]),
                v[0][0],
                v[-1][0],
                len(v),
                sum(x[3] for x in v if x[2] == "out"),
                sum(x[3] for x in v if x[2] == "in"),
            ]
        )
        if flow[-1] != "tcp":
            continue
        hs = []
        for direction in ["out", "in"]:
            data = stream(segments[flow, direction])
            off = 0
            handshake = b""
            while off + 5 <= len(data) and data[off] == 22:
                n = big(data[off + 3 : off + 5])
                handshake += data[off + 5 : off + 5 + n]
                off += 5 + n
            hs.append(handshake)
            if direction == "out" and flow[-2] in [80, 7890]:
                for m in re.finditer(
                    rb"(GET|POST|CONNECT|HEAD) ([^\r\n ]+) HTTP/1\.[01]\r\n(.*?)\r\n\r\n",
                    data,
                    re.S,
                ):
                    method, uri, h = m.groups()
                    host = re.search(rb"(?im)^Host: *([^\r\n]+)", h)
                    pathpart = uri.partition(b"?")[0]
                    keys = [
                        x.partition(b"=")[0]
                        for x in uri.partition(b"?")[2].split(b"&")
                        if x
                    ]
                    plain.append(
                        [
                            flow[0],
                            flow[3],
                            flow[2],
                            method.decode(),
                            host[1].decode() if host else "",
                            pathpart.decode(errors="replace"),
                            ",".join(x.decode(errors="replace")[:36] for x in keys),
                        ]
                    )
        if any(hs):
            try:
                sni = hello(hs[0])
            except (IndexError, ValueError, struct.error):
                sni = "parse_error"
            tls.append(
                [
                    flow[0],
                    flow[2],
                    flow[3],
                    flow[4],
                    v[0][0],
                    sni,
                    *(c in hs[1] for c in certs),
                ]
            )
    for suffix, columns, rows in [
        (
            "frames",
            "frame timestamp epoch_us pid effective_pid interface direction protocol src sport dst dport seq flags payload_bytes wire_bytes",
            frames,
        ),
        (
            "flows",
            "pid local local_port peer port proto first last first_frame last_frame packets out_payload in_payload",
            flows,
        ),
        (
            "binary",
            "frame timestamp pid peer local_port direction payload_bytes prefix field_2_5_BE field_6_7_BE field_10_13_LE sha256",
            binary,
        ),
        (
            "tls",
            "pid local_port peer port first_frame SNI Scholar_leaf_DER Scholar_root_DER",
            tls,
        ),
        ("http", "pid peer local_port method host path query_keys", plain),
    ]:
        table(BASE / f"{name}-{suffix}.csv", columns, rows)
    info = dict(
        file=path.name,
        sha256=sha(path.read_bytes()),
        interfaces=links,
        processes=processes,
        counts=counts,
        packets_by_pid=pids,
        truncated=truncated,
        undecoded=other,
        flows=len(flows),
        binary_packets=len(binary),
        tls_handshakes=len(tls),
        tls_with_scholar_chain=sum(r[-2] and r[-1] for r in tls),
        http_requests=len(plain),
        first=frames[0][1] if frames else None,
        last=frames[-1][1] if frames else None,
    )
    (BASE / f"{name}-summary.json").write_text(json.dumps(info, indent=2))
    print(str(info)[:1150])


if __name__ == "__main__":
    for name in sys.argv[1:]:
        inspect(name)
