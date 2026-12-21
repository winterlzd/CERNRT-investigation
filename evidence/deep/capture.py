"""Coordinate a short macOS PKTAP capture and disposable Open Browser runs."""

import datetime, json, os, pathlib, pwd, shlex, shutil, subprocess as sp, sys, time

os.umask(0o077)
project = pathlib.Path.cwd()
out = project / "evidence/deep"
work = pathlib.Path(sys.argv[1]).resolve(strict=True)
app = work / "Open Browser.app"
assert work.stat().st_uid == os.getuid() and work.stat().st_mode & 0o077 == 0
sp.run(["codesign", "--verify", "--deep", "--strict", app], check=True)
path = work / "browser.pcapng"
assert not path.exists() and not (out / path.name).exists()
shutil.copyfile(
    project / "evidence/scholar-cert1.pem", work / "evidence/scholar-cert1.pem"
)
old = sp.check_output(["ps", "-axo", "pid,comm"], text=True).splitlines()
old_helpers = [
    int(s.split()[0])
    for s in old
    if "/Applications/Open Browser.app/" in s and "Open Browser Helper" in s
]
md = "(proc = 'Open Browser' or proc = 'Open Browser He' or proc = 'Open Browser Helper' or eproc = 'Open Browser' or eproc = 'Open Browser He' or eproc = 'Open Browser Helper')"
for pid in old_helpers:
    md += f" and pid != {pid} and epid != {pid}"
bpf = "(tcp or udp) and (not (host 127.0.0.1 or host ::1) or port 7890 or port 53)"
command = [
    "/usr/bin/timeout",
    "-s",
    "INT",
    "-k",
    "5",
    "185",
    "/usr/sbin/tcpdump",
    "-n",
    "-i",
    "pktap,all",
    "-p",
    "-s",
    "0",
    "-U",
    "-Z",
    pwd.getpwuid(os.getuid()).pw_name,
    "-Q",
    md,
    "-w",
    str(path),
    bpf,
]
# Only system executables run under the authorization dialog. tcpdump relinquishes
# root before opening the output. No caller-owned code is run as administrator.
script = """on run argv
 with timeout of 420 seconds
  do shell script (item 1 of argv) with prompt "仅采集 Open Browser 主进程与测试助手的网络包，最长 185 秒。tcpdump 打开设备后即降权。" with administrator privileges
 end timeout
end run"""


def event(label, **data):
    with (out / "timeline.jsonl").open("a") as f:
        print(
            json.dumps(
                dict(
                    at=datetime.datetime.now().astimezone().isoformat(),
                    event=label,
                    **data,
                ),
                ensure_ascii=False,
            ),
            file=f,
        )


def status():
    if proc.poll() is not None:
        event("capture exit", status=proc.returncode)
        print((out / "capture.log").read_text()[-950:])
        return False
    return True


event("requested", argv=command, excluded_helpers=old_helpers)
with (out / "capture.log").open("w") as log:
    proc = sp.Popen(
        ["/usr/bin/osascript", "-e", script, shlex.join(command)],
        stdout=log,
        stderr=log,
    )
while not path.exists():
    if not status():
        sys.exit(1)
    time.sleep(0.25)
start = time.monotonic()
event("capture opened", uid=path.stat().st_uid)
for name in ["selected", "repeat"]:
    if not status() or time.monotonic() - start > 121:
        break
    time.sleep(4)
    event("start test", name=name)
    code = sp.run(
        [
            "node",
            project / "evidence/run.mjs",
            work,
            name,
            "wiretest",
            "--no-first-run",
            "--no-default-browser-check",
        ],
        cwd=work,
    ).returncode
    event("test exit", name=name, code=code, bytes=path.stat().st_size)
    if (work / (name + ".json")).is_file():
        sp.run(
            [sys.executable, project / "evidence/extract.py", work, name],
            cwd=work,
            check=True,
        )
        for item in (work / "evidence").glob(name + "*"):
            shutil.copyfile(item, out / item.name)
        for item in (work / "img").glob(name + "*"):
            shutil.copyfile(item, project / "img" / ("deep-" + item.name))
proc.wait()
status()
if path.is_file():
    shutil.copyfile(path, out / path.name)
    event("saved", size=path.stat().st_size)
    print("pcapng bytes", path.stat().st_size)
