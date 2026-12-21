import subprocess as sp, concurrent.futures as cf, ipaddress, json, datetime, sys, pathlib


def get(url):
    for mode in ["direct", "system"]:
        route = (
            ["--noproxy", "*"] if mode == "direct" else ["-x", "http://127.0.0.1:7890"]
        )
        r = sp.run(
            ["curl", "-q", "-sSf", "--max-time", "12", *route, url], capture_output=True
        )
        if not r.returncode:
            return mode, r.stdout
    return "error", r.stderr


ips = [str(ipaddress.ip_address(i)) for i in sys.argv[1:]]


def probe(url):
    mode, data = get(url)
    if mode == "error":
        return [url, mode, data.decode()[:100]]
    if "torproject" in url:
        lines = set(data.decode().splitlines())
        return [url, mode, len(lines), {a: a in lines for a in ips}]
    try:
        j = json.loads(data)
        return [url, mode, j]
    except Exception:
        return [url, mode, "non-JSON"]


urls = ["https://check.torproject.org/torbulkexitlist"]
for a in ips:
    urls += [
        "https://api.ipapi.is/?q=" + a,
        "https://proxycheck.io/v2/" + a + "?vpn=1&asn=1",
        "https://ipwho.is/" + a + "?security=1",
        "https://ipinfo.io/" + a + "/json",
    ]
with cf.ThreadPoolExecutor(5) as pool, open("evidence/reputation.jsonl", "a") as w:
    for x in pool.map(probe, urls):
        print(
            json.dumps([datetime.datetime.now().astimezone().isoformat(), *x]),
            file=w,
            flush=True,
        )
