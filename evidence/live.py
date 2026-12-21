"""Open one test tab in the running app. Only accept results from this run on localhost."""

import time, subprocess, json, threading, secrets, ipaddress, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

tests = [
    "https://ipinfo.io/json",
    "https://api.ipify.org/?format=json",
    "https://myip.ipip.net/",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://ifconfig.me/ip",
    "https://domains.google.com/checkip",
    "https://arxiv.org/robots.txt",
    "https://scholar.google.com/robots.txt",
    "https://www.google.com/generate_204",
    "https://api4.ipify.org/",
]
token = "/" + secrets.token_hex(18)
done = threading.Event()
log = Path("evidence/live.jsonl")
phase = -1


def emit(kind, data):
    with log.open("a") as f:
        print(
            json.dumps(
                dict(t=round(time.time() * 1000), kind=kind, phase=phase, data=data),
                ensure_ascii=False,
            ),
            file=f,
        )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path != token:
            return self.send_error(404)
        emit("useragent", self.headers.get("User-Agent"))
        html = """<!doctype html><meta charset=utf-8><title>网络路径测试</title><style>body{margin:4em;font:18px sans-serif;color:#123}pre{line-height:1.7}</style><h2>Open Browser 网络路径测试</h2><pre></pre><script>
const out=document.querySelector('pre'),tests=TESTS;
const send=(i,s)=>fetch(location.pathname,{method:'POST',body:JSON.stringify([i,s])});
(async()=>{for(const [i,u] of tests.entries()){
 await send(i,'begin');out.textContent+=new URL(u).hostname+'  ';
 let body='';try{let r=await fetch(u,{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(8500),mode:i>=6&&i<9?'no-cors':'cors'});body=r.type==='opaque'?'opaque':(await r.text()).slice(0,800);out.textContent+=r.type+' '+r.status}catch(e){body=e.name;out.textContent+=body}
 await send(i,body);out.textContent+='\\n';}
 out.textContent+='测试已结束，此标签页可关闭。';await send(tests.length,'done');window.close()})();</script>""".replace(
            "TESTS", json.dumps(tests)
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(html.encode())

    def do_POST(self):
        global phase
        if self.path != token or self.headers.get("Origin") != origin:
            return self.send_error(403)
        n = int(self.headers.get("Content-Length", "0"))
        i, s = json.loads(self.rfile.read(min(n, 4096)))
        if i == len(tests) and s == "done":
            done.set()
        elif s == "begin":
            phase = i
            emit("action", tests[i])
        else:
            ips = []
            for v in re.findall(r"[0-9a-fA-F:.]{7,}", s):
                try:
                    ips.append(str(ipaddress.ip_address(v)))
                except ValueError:
                    pass
            emit(
                "result",
                ips
                or (
                    s
                    if s in ["TypeError", "TimeoutError", "AbortError", "opaque"]
                    else "no IP"
                ),
            )
        self.send_response(204)
        self.end_headers()


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
origin = "http://127.0.0.1:" + str(server.server_port)
threading.Thread(target=server.serve_forever, daemon=True).start()
emit("listener", origin)


def sockets():
    return set(
        subprocess.run(
            ["lsof", "-nP", "-a", "-p", "25615,25625", "-i"],
            capture_output=True,
            text=True,
        ).stdout.splitlines()[1:]
    )


before = sockets()
subprocess.run(
    ["open", "-a", "/Applications/Open Browser.app", origin + token], check=True
)
end = time.time() + 110
while time.time() < end and not done.wait(0.5):
    after = sockets()
    rows = [
        s.split()[-2:]
        for s in after - before
        if "127.0.0.1:" + str(server.server_port) not in s
    ]
    if rows:
        emit("new socket", rows)
    before |= after
server.shutdown()
server.server_close()
emit("closed", done.is_set())
