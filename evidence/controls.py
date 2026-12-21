import subprocess as sp, concurrent.futures as cf, json, time, datetime
from pathlib import Path

urls = [
    "https://example.com/",
    "https://api.ipify.org/?format=json",
    "https://myip.ipip.net/",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://arxiv.org/abs/1706.03762",
    "https://scholar.google.com/",
    "https://www.google.com/generate_204",
    "https://ipinfo.io/json",
    "https://api4.ipify.org/?format=json",
    "https://4.ipw.cn/",
    "https://6.ipw.cn/",
    "https://ip.sb/",
    "https://ifconfig.me/ip",
]


def probe(task):
    mode, url = task
    args = (
        ["--proxy", "http://127.0.0.1:7890", "--noproxy", ""]
        if mode == "7890"
        else ["--noproxy", "*"] + (["-4"] if mode == "v4" else [])
    )
    result = sp.run(
        [
            "/usr/bin/curl",
            "-q",
            "-sS",
            "--connect-timeout",
            "7",
            "--max-time",
            "13",
            *args,
            "-w",
            "\n%{response_code} %{remote_ip} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{ssl_verify_result}",
            url,
        ],
        capture_output=True,
    )
    body, _, stats = result.stdout.rpartition(b"\n")
    save = url.split("/")[2] in [
        "api.ipify.org",
        "myip.ipip.net",
        "www.cloudflare.com",
        "ipinfo.io",
        "api4.ipify.org",
        "4.ipw.cn",
        "6.ipw.cn",
        "ifconfig.me",
    ]
    return dict(
        time=datetime.datetime.now().astimezone().isoformat(),
        mode=mode,
        url=url,
        exit=result.returncode,
        stats=stats.decode(),
        error=result.stderr.decode(errors="replace")[:200],
        response=body.decode(errors="replace")[:720]
        if save and len(body) < 2000
        else "",
    )


with cf.ThreadPoolExecutor(5) as pool, Path("evidence/controls.jsonl").open("w") as out:
    for r in pool.map(
        probe,
        [(m, u) for u in urls for m in ["direct", "7890", "v4"]]
        + [("direct", u) for u in urls[2:6]],
    ):
        print(json.dumps(r, ensure_ascii=False), file=out, flush=True)
