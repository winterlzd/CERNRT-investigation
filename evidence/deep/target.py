"""Capture the disposable app's verified process IDs, including its NetworkService."""

import sys, pathlib, subprocess as sp, datetime, json, shlex, os, time, pwd, shutil

os.umask(0o077)
root = pathlib.Path.cwd()
dest = root / "evidence/deep"
work = pathlib.Path(sys.argv[1]).resolve(strict=True)
assert work.stat().st_uid == os.getuid() and work.stat().st_mode & 0o077 == 0
pcap = work / "target.pcapng"
assert not pcap.exists() and not (dest / pcap.name).exists()


def record(label, **kwargs):
    with (dest / "target-timeline.jsonl").open("a") as f:
        print(
            json.dumps(
                dict(
                    event=label,
                    t=datetime.datetime.now().astimezone().isoformat(),
                    **kwargs,
                )
            ),
            file=f,
        )


template = (root / "evidence/run.mjs").read_text()
template = template.replace(
    "await wait(9500);",
    "while(!fs.existsSync(root+'/ready') && Date.now()-start<150000)await wait(250);await wait(2500);",
)
template = template.replace(
    "for(let [label,url] of tests)",
    """tests.splice(0,tests.length,['scholar','https://scholar.google.com/'],['arxiv','https://arxiv.org/abs/1706.03762'],['ipinfo','https://ipinfo.io/json'],['cf','https://www.cloudflare.com/cdn-cgi/trace'],['marker','https://example.com/?study=ob-audit-u73'],['fragment','https://example.com/?study=ob-audit-u73#demo'],['bad','https://ob-audit-404.invalid/test?item=ob-audit-u79#onlylocal'],['newtab','chrome://newtab/'],['blank','about:blank']);
 for(let [label,url] of tests)""",
)
template = template.replace("await wait(16000)", "await wait(35000)")
(work / "probe.mjs").write_text(template)
node = sp.Popen(
    [
        "node",
        work / "probe.mjs",
        work,
        "wire",
        "wiretest",
        "--no-first-run",
        "--no-default-browser-check",
    ],
    cwd=work,
)
path = work / "evidence/wire.jsonl"


def find_pids():
    if not path.exists() or not path.stat().st_size:
        return
    pid = json.loads(path.open().readline())["data"]["pid"]
    lines = sp.check_output(
        ["ps", "-axww", "-o", "pid,ppid,command"], text=True
    ).splitlines()
    net = [
        int(l.split()[0])
        for l in lines
        if len(l.split()) > 2
        and l.split()[1] == str(pid)
        and "Open Browser Helper" in l
        and "--utility-sub-type=network.mojom.NetworkService" in l
    ]
    if net and any(
        l.split()[0] == str(pid) and str(work) in l and "--user-data-dir" in l
        for l in lines
        if l.split()
    ):
        extra = (
            [25615]
            if any(
                l.strip().startswith("25615 ")
                and "/Applications/Open Browser.app/Contents/MacOS/Open Browser" in l
                for l in lines
            )
            else []
        )
        return [pid] + net + extra


for _ in range(120):
    ids = find_pids()
    if ids:
        break
    time.sleep(0.25)
if not ids:
    (work / "ready").touch()
    raise RuntimeError("No disposable NetworkService found")
md = " or ".join(f"pid = {i} or epid = {i}" for i in ids)
cmd = [
    "/usr/bin/timeout",
    "-s",
    "INT",
    "-k",
    "5",
    "140",
    "/usr/sbin/tcpdump",
    "-p",
    "-n",
    "-U",
    "-i",
    "pktap,all",
    "-Z",
    pwd.getpwuid(os.getuid()).pw_name,
    "-s",
    "0",
    "-Q",
    md,
    "-w",
    str(pcap),
    "(tcp or udp) and (not (host 127.0.0.1 or host ::1) or port 7890 or port 53)",
]
script = """on run argv
 with timeout of 330 seconds
  do shell script (item 1 of argv) with prompt "补采 Open Browser 测试实例网络服务和浏览器主进程。仅指定 PID，最多 140 秒，打开设备后降权。" with administrator privileges
 end timeout
end run"""
record("request", argv=cmd, pids=ids)
with (dest / "target.log").open("w") as log:
    auth = sp.Popen(
        ["/usr/bin/osascript", "-e", script, shlex.join(cmd)], stdout=log, stderr=log
    )
while not pcap.exists() and auth.poll() is None:
    time.sleep(0.2)
record("gate", capture=pcap.exists())
(work / "ready").touch()
rc = auth.wait()
record("capture exit", status=rc)
if pcap.is_file():
    shutil.copyfile(pcap, dest / pcap.name)
    record("saved", size=pcap.stat().st_size)
print((dest / "target.log").read_text()[-450:])
node.wait()
record("test exit", code=node.returncode)
shutil.copyfile(
    root / "evidence/scholar-cert1.pem", work / "evidence/scholar-cert1.pem"
)
sp.run(
    [sys.executable, root / "evidence/extract.py", work, "wire"], cwd=work, check=True
)
for f in (work / "evidence").glob("wire*"):
    shutil.copyfile(f, dest / f.name)
for f in (work / "img").glob("wire*"):
    shutil.copyfile(f, root / "img" / ("deep-" + f.name))
