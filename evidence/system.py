import subprocess as sp, pathlib, os, datetime, re, hashlib, ssl, concurrent.futures as futures, plistlib

P = pathlib.Path
home = P.home()
now = datetime.datetime.now().astimezone()


def call(a):
    try:
        r = sp.run(a, capture_output=True, timeout=35)
        return r.returncode, (r.stdout + r.stderr).decode(errors="replace")
    except Exception as e:
        return -1, str(e)


match = r"net\.open\.browser|open[ _-]?browser|WS299J65H4|qihoo|360safe|scholar\.edu\.cn|赛尔|cernet|360chrome|mitmproxy|wireshark|tcpdump|proxyman|charles|flclash"


def savechecks(items, filename):
    with open("evidence/" + filename, "w") as f:
        print(now, file=f)
        for args, rx in items:
            cmd = args.split() if isinstance(args, str) else args
            code, text = call(cmd)
            print(
                "\n$",
                *cmd,
                "\nexit",
                code,
                "lines",
                len(text.splitlines()),
                "filter",
                rx,
                file=f,
            )
            if rx:
                text = "\n".join(
                    l[:300] for l in text.splitlines() if re.search(rx, l, re.I)
                )
            print(text, file=f)


savechecks(
    [
        ("sw_vers", None),
        ("uname -m", None),
        ("csrutil status", None),
        ("spctl --status", None),
        ("pkgutil --pkg-info net.open.browser", None),
        ("pkgutil --pkgs", match),
        ("systemextensionsctl list", None),
        ("kmutil showloaded --list-only", match + "|denied|error"),
        ("profiles status -type enrollment", None),
        ("profiles list -type configuration", None),
        ("scutil --proxy", None),
        ("scutil --nc list", None),
        ("scutil --dns", r"nameserver|if_index|resolver #"),
        ("route -n get default", None),
        ("networksetup -listallnetworkservices", None),
        ("launchctl list", match),
        ("launchctl print system", match),
        ("sfltool dumpbtm", match + "|denied|error"),
        ("crontab -l", match + "|no crontab|denied"),
        ("security list-keychains", None),
        ("security dump-trust-settings -s", r"Number of trusted certs|^Cert \d+:"),
        ("ls -l /Library/Keychains", None),
        ("ls -l /dev/bpf0", None),
        ("lsof -nP /dev/bpf0", None),
        ("lsof -nP -a -c Open -U", r"Open\\x20B"),
        (
            "cat /etc/hosts",
            r"^[^#].*(360|scholar|google|openbrowser|cernet|ipify|arxiv|cloudflare)",
        ),
        ("ls -la /etc/resolver", None),
        ("ls -la /Library/StartupItems", None),
        ("ls -la /Library/Extensions", None),
        ("ls -la /Library/SystemExtensions", None),
        (["ls", "-la", "/Library/Managed Preferences"], None),
    ]
    + [
        (
            [
                "sqlite3",
                "-readonly",
                str(base / "Library/Application Support/com.apple.TCC/TCC.db"),
                "select service,client,auth_value,datetime(last_modified,'unixepoch','localtime') from access where client like '%net.open.browser%' or client like '%Open Browser%';",
            ],
            None,
        )
        for base in [home, P("/")]
    ],
    "system.txt",
)
with open("evidence/persistence.txt", "w") as out:
    for base in [home, P("/")]:
        for d in [
            "LaunchAgents",
            "LaunchDaemons",
            "PrivilegedHelperTools",
            "Preferences",
            "Application Support",
            "Internet Plug-Ins",
            "Managed Preferences",
            "PreferencePanes",
            "Security",
            "SystemExtensions",
            "Logs",
            "Caches",
            "Extensions",
            "StartupItems",
        ]:
            folder = base / "Library" / d
            if not folder.is_dir():
                continue
            try:
                for item in folder.iterdir():
                    info = item.lstat()
                    t = datetime.datetime.fromtimestamp(info.st_birthtime).astimezone()
                    ex = ""
                    if d.startswith("Launch") and item.suffix == ".plist":
                        with item.open("rb") as f:
                            obj = plistlib.load(f)
                        ex = str(
                            (
                                obj.get("Label"),
                                obj.get("Program")
                                or (obj.get("ProgramArguments") or [""])[0],
                                bool(re.search(match, str(obj), re.I)),
                            )
                        )
                    if (
                        ex
                        or re.search(match, item.name, re.I)
                        or 1797814296 <= info.st_birthtime <= 1797814440
                    ):
                        print(t, item, ex, file=out)
            except Exception as e:
                print(e, file=out)
    for d in [
        P("/etc"),
        P("/usr/local/bin"),
        P("/opt/homebrew/bin"),
        P("/Library/Application Support"),
        home / "Library/Application Support/Open Browser/NativeMessagingHosts",
        home / "Library/Application Support/Open Browser/Default/Extensions",
    ]:
        print("Checking", d, d.exists(), file=out)
        if d.is_dir():
            for f in d.iterdir():
                if (
                    re.search(match, f.name, re.I)
                    or 1797814296 <= f.lstat().st_birthtime <= 1797814440
                    or "Open Browser" in str(d)
                ):
                    print(f, file=out)


def cert(p):
    b = ssl.PEM_cert_to_DER_cert(p)
    r = sp.run(
        [
            "openssl",
            "x509",
            "-noout",
            "-subject",
            "-issuer",
            "-dates",
            "-ext",
            "basicConstraints",
        ],
        input=p,
        text=True,
        capture_output=True,
    )
    return hashlib.sha256(b).hexdigest() + " " + " ".join(r.stdout.split())


with open("evidence/certificates.txt", "w") as out:
    for store in [
        home / "Library/Keychains/login.keychain-db",
        "/Library/Keychains/System.keychain",
        "/System/Library/Keychains/SystemRootCertificates.keychain",
    ]:
        code, text = call(["security", "find-certificate", "-a", "-p", str(store)])
        pems = re.findall(
            "-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S
        )
        print(store, "exit", code, "count", len(pems), file=out)
        with futures.ThreadPoolExecutor(5) as pool:
            for row in pool.map(cert, pems):
                print(row, file=out)
