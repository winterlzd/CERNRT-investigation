"""Extract only whitelisted fields and public test markers from isolated Chromium NetLogs."""

from pathlib import Path
import base64, json, hashlib, urllib.parse as url, sys, collections, re, ssl, ipaddress, gzip

E = Path("evidence")
D = Path(sys.argv[1])
sha = lambda b: hashlib.sha256(b).hexdigest()


def safe(s):
    u = url.urlsplit(s)
    path = re.sub(r"[a-zA-Z0-9_.%-]{26,}", "~", u.path)
    return f"{u.scheme}://{u.hostname}{path}" if u.hostname else u.scheme + ":"


def args(s):
    u = url.urlsplit(s)
    out = {}
    for k, v in url.parse_qsl(u.query, keep_blank_values=True):
        if len(k) > 36:
            k = "~"
        if k in ["m", "m2", "mid", "guid", "id"] and v:
            out[k] = f"{len(v)} chars sha256:{sha(v.encode())[:12]}"
        elif k in [
            "type",
            "pro",
            "pid",
            "ver",
            "ov",
            "oem",
            "ty",
            "t",
            "sf",
            "src",
            "cmn",
            "hmn",
        ] and re.fullmatch(r"[a-zA-Z0-9_ .-]{0,22}", v):
            out[k] = v
        elif "ob-audit" in url.unquote(v) and len(v) < 170:
            out[k] = v
        else:
            out[k] = f"[{len(v)}]"
    return out


def emit(f, d):
    print(json.dumps(d, ensure_ascii=False, separators=(",", ":")), file=f)


def run(n):
    path = D / (n + ".json")
    data = json.loads(path.read_bytes())
    C = data["constants"]
    types = {v: k for k, v in C["logEventTypes"].items()}
    offset = int(C["timeTickOffset"])
    seq = [json.loads(l) for l in (E / (n + ".jsonl")).read_text().splitlines()]
    start = seq[0]["t"]
    actions = [(v["t"], v["phase"]) for v in seq if v["kind"] == "action"]
    records = []
    last = {}
    counts = collections.Counter()
    ids = set()
    peer = {}
    meta = []
    events = []
    sent = []
    errors = []
    extra = set()
    for x in data["events"]:
        i = x["source"]["id"]
        a = x.get("params", {})
        t = int(x["time"]) + offset
        kind = types[x["type"]]
        s = a.get("url", "")
        phase = next((v for at, v in reversed(actions) if t >= at), "startup")
        b = dict(ms=t - start, id=i, event=kind)
        r = last.get(i)
        if kind == "URL_REQUEST_START_JOB" and s:
            r = dict(
                id=i,
                ms=t - start,
                phase=phase,
                method=a.get("method"),
                url=safe(s),
                params=args(s),
            )
            records.append(r)
            last[i] = r
            counts[url.urlsplit(s).hostname] += 1
        if (
            r
            and kind.startswith("HTTP_TRANSACTION_")
            and "SEND_REQUEST_HEADERS" in kind
        ):
            r["send_ms"] = t - start
            h = {}
            for l in a.get("headers", []):
                k, _, v = l.partition(": ")
                k = k.lower()
                if k in [
                    "user-agent",
                    "content-type",
                    "content-length",
                    "sec-fetch-site",
                    "sec-fetch-mode",
                    "sec-fetch-dest",
                    ":method",
                    ":scheme",
                    ":authority",
                    "host",
                ]:
                    h[k] = v
                if k == "referer":
                    r["referer"] = safe(v)
                    r["ref_has_query"] = "?" in v
                    h[k] = safe(v)
            if re.search(
                "360|scholar|so\\.com|google\\.com|example\\.com|arxiv", r["url"]
            ):
                sent.append(dict(**b, url=r["url"], params=r["params"], headers=h))
        if r and kind == "HTTP_TRANSACTION_SEND_REQUEST_BODY":
            r["body_len"] = a.get("length")
        if r and kind == "HTTP_TRANSACTION_READ_RESPONSE_HEADERS":
            r["response"] = a["headers"][0][:45]
            r["response_ms"] = t - start
        if r and a.get("net_error"):
            r["net_error"] = a["net_error"]
        if kind == "CERT_VERIFIER_JOB":
            if "host" in a:
                events.append(dict(**b, host=a["host"]))
            if "cert_status" in a:
                certs = a.get("verified_cert", {}).get("certificates", [])
                hs = [sha(ssl.PEM_cert_to_DER_cert(c)) for c in certs]
                events.append(
                    dict(
                        **b,
                        cert_status=a["cert_status"],
                        additional=a.get("is_issued_by_additional_trust_anchor"),
                        known=a.get("is_issued_by_known_root"),
                        chain=hs,
                    )
                )
        if kind == "SSL_CERTIFICATES_RECEIVED" and a.get("certificates"):
            hs = [sha(ssl.PEM_cert_to_DER_cert(c)) for c in a["certificates"]]
            events.append(dict(**b, chain=hs))
            if (
                sha(ssl.PEM_cert_to_DER_cert((E / "scholar-cert1.pem").read_text()))
                in hs
            ):
                ids.add(i)
        if (
            kind
            in [
                "DNS_TRANSACTION_QUERY",
                "DNS_TRANSACTION",
                "TCP_CONNECT",
                "TCP_CONNECT_ATTEMPT",
                "PROXY_RESOLUTION_SERVICE_RESOLVED_PROXY_LIST",
                "SSL_CONNECT",
                "HTTP_STREAM_JOB_CONTROLLER_BOUND",
                "HTTP_STREAM_REQUEST_BOUND_TO_JOB",
                "SOCKET_POOL_BOUND_TO_SOCKET",
                "HTTP2_SESSION_INITIALIZED",
                "HOST_RESOLVER_MANAGER_JOB",
                "DNS_TRANSACTION_RESPONSE",
                "HTTP_STREAM_JOB",
                "PROXY_CONFIG_CHANGED",
            ]
            and a
        ):
            fields = {
                k: a[k]
                for k in [
                    "qname",
                    "hostname",
                    "local_address",
                    "remote_address",
                    "address",
                    "address_list",
                    "net_error",
                    "version",
                    "is_resumed",
                    "cipher_suite",
                    "next_proto",
                    "proxy_info",
                    "proxy_chain",
                    "source_dependency",
                    "host",
                    "secure_dns_mode",
                    "query_type",
                    "answer_count",
                    "rcode",
                    "response_buffer",
                ]
                if k in a
            }
            if "remote_address" in a:
                peer[i] = a["remote_address"]
            if fields:
                events.append(dict(**b, **fields))
        if kind == "HOST_RESOLVER_DNS_TASK_EXTRACTION_RESULTS" and a:
            events.append(
                dict(
                    **b,
                    results=[
                        {
                            k: y[k]
                            for k in [
                                "domain_name",
                                "query_type",
                                "endpoints",
                                "source",
                                "error",
                            ]
                            if k in y
                        }
                        for y in a.get("results", [])
                    ],
                )
            )
        if kind == "SOCKET_BYTES_SENT" and a.get("bytes"):
            raw = base64.b64decode(a["bytes"])
            line = raw.split(b"\r\n", 1)[0]
            if line.startswith((b"GET ", b"POST ")) and b"360.cn" in raw[:280]:
                uri = line.decode(errors="replace").split(" ")[1]
                host = re.search(rb"(?i)\r\nHost: ([^\r]+)", raw)
                host = host[1].decode() if host else ""
                if uri.startswith("/"):
                    uri = "http://" + host + uri
                body = raw.partition(b"\r\n\r\n")[2]
                events.append(
                    dict(
                        **b,
                        host=host,
                        url=safe(uri),
                        params=args(uri),
                        length=len(raw),
                        sha256=sha(raw),
                        body_length=len(body),
                        body_hash=sha(body),
                    )
                )
        if (
            kind == "URL_REQUEST_JOB_FILTERED_BYTES_READ"
            and r
            and r["url"].endswith("/sorry/index")
        ):
            raw = base64.b64decode(a.get("bytes", ""))
            m = re.search(rb"IP address: ([.0-9a-fA-F:]+)<br>Time: ([^<]+)", raw)
            if m:
                events.append(
                    dict(
                        **b,
                        ip=m[1].decode(),
                        time=m[2].decode(),
                        response_sha256=sha(raw),
                    )
                )
    for suffix, rows in [("requests", records), ("network", events), ("headers", sent)]:
        with (E / f"{n}-{suffix}.jsonl").open("w") as f:
            for row in rows:
                emit(f, row)
    # Preserve actual encrypted TLS socket bytes only. No synthetic IP or TCP headers.
    if ids:
        with gzip.open(E / f"{n}-scholar-tls.jsonl.gz", "wt") as f:
            for x in data["events"]:
                i = x["source"]["id"]
                a = x.get("params", {})
                kind = types[x["type"]]
                if (
                    i in ids
                    and kind in ["SOCKET_BYTES_SENT", "SOCKET_BYTES_RECEIVED"]
                    and "bytes" in a
                ):
                    emit(
                        f,
                        dict(
                            id=i,
                            peer=peer.get(i),
                            ms=int(x["time"]) + offset - start,
                            event=kind,
                            **a,
                        ),
                    )
    stats = dict(
        source=n,
        raw_sha256=sha(path.read_bytes()),
        start_ms=start,
        events=len(data["events"]),
        jobs=len(records),
        domains=counts.most_common(),
        tls_sockets={i: peer.get(i) for i in ids},
        capture=C.get("logCaptureMode"),
    )
    (E / f"{n}-summary.json").write_text(json.dumps(stats, indent=2))
    print(n, len(records), len(ids), len(sent))


for n in sys.argv[2:]:
    run(n)
