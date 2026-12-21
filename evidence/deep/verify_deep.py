"""Verify the two local captures and their relation to the selected test artifacts offline."""

from analyze import BASE, blocks, options, unpack, sha, little, big, stream, hello
import csv, json, re, ssl, struct, zipfile
from collections import defaultdict


def load(name):
    return json.loads((BASE / name).read_bytes())


def rows(name):
    with (BASE / name).open() as f:
        return list(csv.DictReader(f))


def events(name):
    with (BASE / name).open() as f:
        return [json.loads(x) for x in f]


def packets(name):
    path = BASE / (name + ".pcapng")
    info = load(name + "-summary.json")
    assert sha(path.read_bytes()) == info["sha256"]
    links = []
    out = {}
    captured = bytearray()
    seqs = defaultdict(set)
    pids = []
    for kind, b in blocks(path):
        if kind == 1:
            links.append((little(b[:2]), options(b[8:])[2]))
        if kind == 0x80000001:
            pids.append(little(b[:4]))
        if kind != 6:
            continue
        idx, h, l, n, orig = struct.unpack_from("<IIIII", b)
        assert n == orig
        t = (h << 32) | l
        pkt = b[20 : 20 + n]
        link, iface = links[idx]
        d = unpack(pkt, link)
        assert d
        opt = options(b[20 + ((n + 3) & ~3) :])
        pid = pids[little(opt[0x8001])]
        epid = pids[little(opt[0x8003])] if 0x8003 in opt else -1
        if name == "target":
            assert {pid, epid}.intersection([29878, 29897, 25615])
        if iface == b"en0":
            captured += struct.pack("<IIII", *divmod(t, 10**6), n, orig) + pkt
        if "1.192.137.10" in (d[0], d[2]):
            assert 25615 in [pid, epid] and d[6] == 16 and not d[-1]
            seqs[d[0]].add(d[5])
        out[len(out) + 1] = d
    assert captured == (BASE / (name + "-en0.pcap")).read_bytes()[24:]
    assert len(out) == info["counts"]["packets"]
    print(
        "OK",
        name,
        len(out),
        "frames, all en0 packet bytes and times match classic PCAP, keepalive sequences",
        dict(seqs),
    )
    return out, seqs


def handshake(data):
    hs = b""
    while data[:1] == b"\x16":
        n = big(data[3:5])
        assert len(data) >= 5 + n
        hs += data[5 : 5 + n]
        data = data[5 + n :]
    return hs


def certlist(hs):
    while len(hs) >= 4:
        kind, n = hs[0], big(hs[1:4])
        data = hs[4 : 4 + n]
        hs = hs[4 + n :]
        if kind != 11:
            continue
        assert big(data[:3]) == len(data) - 3
        data = data[3:]
        result = []
        while data:
            size = big(data[:3])
            assert size > 0 and len(data) >= size + 3
            result.append(data[3 : 3 + size])
            data = data[3 + size :]
        return result


def check():
    browser, s1 = packets("browser")
    target, s2 = packets("target")
    assert len(s1) == 2 and all({n + 16 for n in v} == s2[k] for k, v in s1.items())
    hashes = [e["hash"] for e in load("selected-main.json") if "hash" in e]
    assert [sha(browser[n][-1]) for n in (6, 7, 10, 12, 13, 15, 16)] == hashes and len(
        hashes
    ) == 7
    print("OK binary exchange, all 7 TCP payloads match NetLog")

    def tcp(port, direction):
        return stream(
            [
                (d[5], d[-1])
                for d in target.values()
                if d[4] == 6 and d[direction] == port and d[-1]
            ]
        )

    expected = [
        ssl.PEM_cert_to_DER_cert((BASE.parent / f"scholar-cert{i}.pem").read_text())
        for i in [1, 2]
    ]
    for port in [52727, 52728]:
        assert hello(handshake(tcp(port, 1))) == "scholar.google.com"
        assert certlist(handshake(tcp(port, 3))) == expected
        print(
            "OK TLS Certificate message, exact leaf and CA for scholar.google.com, port",
            port,
        )
    q = target[287]
    a = target[289]
    assert (
        q[2:5] == ("223.5.5.5", 53, 17)
        and q[-1][12:] == b"\x07scholar\x06google\x03com\x02hk\0\0\1\0\1"
    )
    assert (
        q[-1][:2] == a[-1][:2]
        and q[1] == a[3]
        and a[-1][-4:] == bytes([199, 59, 148, 20])
    )
    assert b"CONNECT translate.googleapis.com:443 " in tcp(
        52865, 1
    ) and b"CONNECT update.googleapis.com:443 " in tcp(52884, 1)
    assert (BASE.parent / "khtn_23.dat").read_bytes() in tcp(52867, 3)
    print("OK system DNS exchange, both proxy CONNECTs and khtn_23.dat body")
    top = load("test-top-sites.json")
    forms = rows("siteinfo.csv")
    assert len(forms) == 6
    for (rank, url), row, reply in zip(
        top["thumbnails"], forms, [3123, 3708, 3758, 3776, 3786, 3815], strict=True
    ):
        body = target[int(row["frame"])][-1]
        assert (
            body.startswith(b"POST /site/info ")
            and b"Host: cloud.browser.360.cn" in body
        )
        params = dict(re.findall(rb'name="([^"]+)"\r\n\r\n(.*?)\r\n--', body, re.S))
        assert sha(params[b"sitedata"]) == row["sha256_sitedata"]
        response = json.loads(target[reply][-1].split(b"\r\n\r\n", 1)[1])
        assert int(params[b"rn"]) + 360 == int(response["rn"])
        assert len(params[b"sitedata"]) == 2 * (len(url.partition("?")[0]) - 4)
        if rank == 0:
            first = response["data"][0]
            assert (
                first["title"] == "谷歌学术搜索"
                and first["logo"].encode()
                == b"http://p4.qhimg.com" + tcp(52949, 1).split(b" ")[1]
            )
    assert (
        tcp(52949, 3).split(b"\r\n\r\n", 1)[1] == (BASE / "download.png").read_bytes()
    )
    assert sha((BASE / "cache.jpg").read_bytes()) == top["sitelogos"]["sha256"]
    print(
        "OK 6 HTTP forms and corresponding replies, Scholar title, PNG download and cached JPEG digest"
    )
    with zipfile.ZipFile(BASE / "errorpage.zip") as z:
        assert z.read("neterror.js") == (BASE / "neterror.js.txt").read_bytes()
    assert sha((BASE / "errorpage.zip").read_bytes()) == next(
        v
        for k, v in load("../payload.json")["pkg"].items()
        if k.endswith("/errorpage.zip")
    )
    for n, count in [("selected", 7), ("wire", 4)]:
        marker = next(
            x["data"]
            for x in events(n + ".jsonl")
            if x["kind"] == "action" and x["phase"] == "bad"
        )
        requests = {r["id"]: r for r in events(n + "-requests.jsonl")}
        fields = load(n + "-error.json")
        assert len({v[0] for v in fields}) == count and marker.endswith("#onlylocal")
        for i, host, field, values in fields:
            assert (
                requests[i]["url"].startswith("https://" + host + "/")
                and " 200" in requests[i]["response"]
                and any(v == marker for k, v in values)
            )
        beacons = [r for r in requests.values() if r["url"].endswith("/861.9455.gif")]
        assert len(beacons) == 5 and all(
            " 200" in r["response"] and r["params"]["m"].endswith("50e94847edbe")
            for r in beacons
        )
        print(
            "OK",
            n,
            "5 navigation beacons and",
            count,
            "requests containing the full failed URL",
        )


if __name__ == "__main__":
    check()
