"""Offline consistency checks on evidence. No imports into the trust store."""

import base64, collections, csv, gzip, hashlib, json, pathlib, re, ssl, sys, urllib.parse

E = pathlib.Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rows(name):
    with (E / (name + ".jsonl")).open() as stream:
        return [json.loads(s) for s in stream]


def check(msg, condition):
    if not condition:
        raise ValueError(msg)
    print("OK", msg)


with (E / "OpenBrowser-1.1.1057.64.pkg").open("rb") as f:
    pkg = hashlib.file_digest(f, "sha256").hexdigest()
check("PKG SHA-256 " + pkg, (E / "pkg-comparison.txt").read_text().count(pkg) == 2)
payload = json.loads((E / "payload.json").read_text())
diff = payload["differences"]
check(
    "only added file khtn.dat",
    len(diff) == 1
    and list(diff)[0].endswith("/khtn.dat")
    and list(diff.values())[0][0] is None,
)
body = (E / "khtn_23.dat").read_bytes()[175:]
check(
    "download 984-byte suffix == installed khtn.dat",
    len(body) == 984 and digest(body) == list(diff.values())[0][1],
)
certs = [
    ssl.PEM_cert_to_DER_cert((E / f"scholar-cert{i}.pem").read_text()) for i in [1, 2]
]
chain = list(map(digest, certs))
for i, tag in enumerate(["leaf", "ca"]):
    s = (E / (tag + "-details.txt")).read_text()
    check(tag + " fingerprint " + chain[i], chain[i] in s.lower().replace(":", ""))
check(
    "root not found in enumerated macOS stores",
    chain[1] not in (E / "certificates.txt").read_text().lower(),
)
if "--installed" in sys.argv:
    rel = next(
        k
        for k, v in payload["pkg"].items()
        if k.endswith("/Open Browser Framework") and not v.startswith("link:")
    )
    app = pathlib.Path("/Applications/Open Browser.app")
    b = (app / rel).read_bytes()
    check("installed framework matches PKG", digest(b) == payload["pkg"][rel])
    offsets = [m.start() for m in re.finditer(re.escape(base64.b64encode(certs[1])), b)]
    check("embedded root base64 offsets " + str(offsets), len(offsets) > 0)
for n in ["native", "repeat"]:
    cert_jobs = {}
    hosts = set()
    sockets = collections.defaultdict(bytearray)
    for r in rows(n + "-network"):
        if r["event"] != "CERT_VERIFIER_JOB":
            continue
        if "host" in r:
            cert_jobs[r["id"]] = r["host"]
        if (
            r.get("chain") == chain
            and r.get("cert_status") == 0
            and r.get("additional")
            and not r.get("known")
        ):
            hosts.add(cert_jobs[r["id"]])
    check(
        n + " verified Scholar chain for " + ", ".join(sorted(hosts)),
        "scholar.google.com" in hosts,
    )
    with gzip.open(E / f"{n}-scholar-tls.jsonl.gz", "rt") as stream:
        for r in map(json.loads, stream):
            data = base64.b64decode(r["bytes"])
            assert len(data) == r["byte_count"]
            sockets[r["id"], r["event"]].extend(data)
    # The leaf spans multiple TLS records. Concatenate only the plaintext handshake records.
    matches = []
    for (i, k), b in sockets.items():
        if not k.endswith("RECEIVED"):
            continue
        off = 0
        handshake = bytearray()
        while off + 5 <= len(b) and b[off] == 22:
            length = int.from_bytes(b[off + 3 : off + 5], "big")
            handshake.extend(b[off + 5 : off + 5 + length])
            off += length + 5
        if all(c in handshake for c in certs):
            matches.append(i)
    check(
        n + " both certificate DERs in TLS handshakes " + str(matches), len(matches) > 0
    )
check(
    "same upstream IP shown by Google and Wikimedia",
    all(
        "202.112.212.32" in (E / f).read_text()
        for f in ["429-extract.txt", "wiki-extract.txt"]
    ),
)
markers = [r for r in rows("selected-headers") if r["id"] in (1177, 1225)]
check(
    "error page sent complete marker including fragment",
    len(markers) == 2
    and all(
        "https://ob-audit-404.invalid/paper/demo?scope=ob-audit-u57#onlylocal"
        in urllib.parse.unquote(str(x["params"]))
        for x in markers
    ),
)
beacons = []
timing = []
for n in ["default", "native", "triggers", "selected", "repeat"]:
    rr = rows(n + "-requests")
    run = rows(n)
    actions = {r["phase"]: r["t"] for r in run if r["kind"] == "action"}
    for r in rr:
        if r["url"].endswith("/861.9455.gif"):
            beacons.append(
                [
                    n,
                    r["id"],
                    r["phase"],
                    r["send_ms"],
                    r.get("referer"),
                    r.get("ref_has_query"),
                    r["params"]["m"],
                    r.get("response"),
                ]
            )
    for r in run:
        if r["kind"] != "doc":
            continue
        d = r["data"]
        timing.append(
            [
                n,
                r["phase"],
                d["url"],
                d["status"],
                r["t"] - actions[r["phase"]],
                d.get("remoteIPAddress"),
                d.get("remotePort"),
                d["protocol"],
                d.get("tls"),
                d.get("subject"),
                d.get("issuer"),
            ]
        )
check(
    "34 navigation beacons, 1 pseudonym, all 200, no query",
    len(beacons) == 34
    and len(set(r[6] for r in beacons)) == 1
    and all("200" in r[-1] and r[5] is False for r in beacons),
)
if "--tables" in sys.argv:
    for name, columns, table in [
        (
            "beacons",
            "run id action send_ms_from_launch referer has_query m_digest response",
            beacons,
        ),
        (
            "documents",
            "run action url status ms_from_action peer port protocol TLS subject issuer",
            timing,
        ),
    ]:
        with (E / (name + ".csv")).open("w", newline="") as out:
            writer = csv.writer(out)
            writer.writerow(columns.split())
            writer.writerows(table)
