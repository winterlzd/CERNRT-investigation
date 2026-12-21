"""Write classic Ethernet PCAPs from original pcapng blocks, preserving bytes and times."""

from frames import BASE, blocks, options, struct
import hashlib, sys, subprocess, json

for name in sys.argv[1:]:
    src = BASE / f"{name}.pcapng"
    dest = BASE / f"{name}-en0.pcap"
    links = []
    count = 0
    with dest.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 524288, 1))
        for k, b in blocks(src):
            if k == 1:
                opts = options(b[8:])
                links.append(
                    (int.from_bytes(b[:2], "little"), opts.get(2), opts.get(9, b"\x06"))
                )
            if k != 6:
                continue
            i, hi, lo, n, orig = struct.unpack_from("<IIIII", b)
            if links[i][:2] != (1, b"en0"):
                continue
            assert links[i][2] == b"\x06"
            seconds, us = divmod((hi << 32) | lo, 10**6)
            out.write(struct.pack("<IIII", seconds, us, n, orig))
            out.write(b[20 : 20 + n])
            count += 1
    checks = []
    for path in [src, dest]:
        r = subprocess.run(
            ["/usr/sbin/tcpdump", "-nn", "-r", path, "-q", "-tt"],
            capture_output=True,
            check=True,
        )
        checks.append(
            dict(
                file=path.name,
                bytes=path.stat().st_size,
                packets=len(r.stdout.splitlines()),
                sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            )
        )
    print(checks)
    assert checks[1]["packets"] == count
    (BASE / f"{name}-readback.json").write_text(json.dumps(checks, indent=2))
