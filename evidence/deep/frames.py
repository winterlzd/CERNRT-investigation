"""Read macOS little endian pcapng. Retain frame numbers and exact microsecond times."""

from collections import Counter
from pathlib import Path
import ipaddress
import struct

BASE = Path(__file__).resolve().parent


def blocks(path):
    with path.open("rb") as f:
        while header := f.read(8):
            kind, length = struct.unpack("<II", header)
            if not 12 <= length <= 16 * 1024**2 or length % 4:
                raise ValueError((f.tell(), kind, length))
            content = f.read(length - 12)
            if f.read(4) != header[4:]:
                raise ValueError("truncated block")
            yield kind, content


def options(b):
    o = {}
    while len(b) >= 4:
        k, size = struct.unpack_from("<HH", b)
        if k == 0:
            break
        o[k] = b[4 : 4 + size]
        b = b[4 + ((size + 3) & ~3) :]
    return o


def unpack(b, link):
    if link == 1:
        offset = 14
        while b[offset - 2 : offset] in (b"\x81\0", b"\x88\xa8"):
            offset += 4
    elif link in (0, 108):
        offset = 4
    elif link in (101, 12, 228, 229):
        offset = 0
    else:
        raise ValueError(("link", link))
    b = b[offset:]
    if b[0] >> 4 == 4:
        src, dst = b[12:16], b[16:20]
        proto = b[9]
        off = 4 * (b[0] & 15)
        if int.from_bytes(b[6:8], "big") & 8191:
            return
        b = b[: int.from_bytes(b[2:4], "big")]
    elif b[0] >> 4 == 6:
        src, dst = b[8:24], b[24:40]
        proto = b[6]
        off = 40
        b = b[: 40 + int.from_bytes(b[4:6], "big")]
        while proto in (0, 43, 44, 60):
            size = 8 if proto == 44 else 8 * (b[off + 1] + 1)
            proto = b[off]
            off += size
    else:
        return
    if proto not in (6, 17):
        return
    b = b[off:]
    sport, dport = struct.unpack_from("!HH", b)
    if proto == 6:
        seq = int.from_bytes(b[4:8], "big")
        flags = b[13]
        payload = b[(b[12] >> 4) * 4 :]
    else:
        seq = flags = 0
        payload = b[8:]
    return (
        str(ipaddress.ip_address(src)),
        sport,
        str(ipaddress.ip_address(dst)),
        dport,
        proto,
        seq,
        flags,
        payload,
    )


if __name__ == "__main__":
    kinds = Counter()
    opts = Counter()
    interfaces = []
    seen = 0
    for k, b in blocks(BASE / "browser.pcapng"):
        kinds[k] += 1
        if k == 1:
            interfaces.append(int.from_bytes(b[:2], "little"))
            print("if", interfaces[-1], options(b[8:]).get(2))
        elif k == 6:
            idx, hi, lo, cap, orig = struct.unpack_from("<IIIII", b)
            o = options(b[20 + ((cap + 3) & ~3) :])
            opts.update(o.keys())
            if seen < 3:
                print("epb", idx, [(hex(k), len(v), v[:4].hex()) for k, v in o.items()])
                seen += 1
        elif k != 0xA0D0D0A and kinds[k] <= 4:
            print("block", hex(k), len(b), b[:28])
    print(kinds, opts)
