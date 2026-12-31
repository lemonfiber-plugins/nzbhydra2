"""What NZBHydra2 counts as a wrong sign-in and whom it blocks, and how often the adapter signs in."""
import base64, json, os, re, secrets, subprocess, sys, tempfile, time, tomllib, urllib.error, urllib.request

NEW = sys.argv[1]
S = tomllib.load(open("plugin.toml", "rb"))["service"]
UP = next(s for s in S if "fronts" not in s); OLD = next(s for s in S if "fronts" in s)
NAME, WORD, WRONG = "jane", "Ab-" + secrets.token_hex(12), "Cd-" + secrets.token_hex(12)
BASE, bad = "http://127.0.0.1:18081", []

def sh(*a): return subprocess.run(a, capture_output=True, text=True)
def call(url, method="GET", body=None, headers={}):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, body, dict(headers), method=method), timeout=60) as r: return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e: return e.code, e.read().decode(errors="replace")
    except OSError as e: return 0, type(e).__name__
def ask(address, word=None):
    h = {"X-Forwarded-For": address}
    if word: h["Authorization"] = "Basic " + base64.b64encode(f"{NAME}:{word}".encode()).decode()
    return call(BASE + "/internalapi/config", headers=h)[0]
def counted(address): return [int(n) for n in re.findall(r"(\d+) failed access attempts from IP/host " + re.escape(address) + r"\b", (lambda r: r.stdout + r.stderr)(sh("docker", "logs", "upstream")))]
def fails():
    r = sh("docker", "logs", "upstream")
    return [(a, int(n)) for n, a in re.findall(r"(\d+) failed access attempts from IP/host ([0-9.]+)", r.stdout + r.stderr)]
def adapter(image, word):
    at = tempfile.mkdtemp(); key = secrets.token_hex(24)
    for f, t in (("lemonfiber.key", key), ("upstream.json", json.dumps({"username": NAME, "password": word}))):
        open(f"{at}/{f}", "w").write(t); os.chmod(f"{at}/{f}", 0o600)
    sh("docker", "rm", "-f", "adapter")
    r = sh("docker", "run", "-d", "--name", "adapter", "--network", "real", "--ip", "10.77.0.20", "-p", "18080:8080", "--user", f"{os.getuid()}:{os.getgid()}", "--read-only", "-v", f"{at}:/config:ro", image); assert r.returncode == 0, r.stderr
    def say(operation="owner"):
        for _ in range(30):
            got = call(f"http://127.0.0.1:18080/lemonfiber/owner.claim/v1/{operation}", "POST", b"{}", {"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
            if got[0]: return got
            time.sleep(1)
    return say
def show(what, got, want=None):
    ok = want is None or got == want
    print("     " if want is None else "ok   " if ok else "BAD  ", what, "->", got, flush=True)
    if not ok: bad.append(what)

sh("docker", "network", "create", "--subnet", "10.77.0.0/24", "real")
r = sh("docker", "run", "-d", "--name", "upstream", "--network", "real", "--network-alias", UP["id"], "-p", f"18081:{UP.get('listens', UP['port'])}", "-v", "/config", f"{UP['image']}@{UP['digest']}"); assert r.returncode == 0, r.stderr
for _ in range(180):
    if call(BASE + UP["health"]["path"])[0] == 200: break
    time.sleep(1)
else: sys.exit("the service did not come up")
say = adapter(NEW, WORD); print("claimed:", say("claim")[0])
for _ in range(60):
    if say() == (200, '"ours"'): break
    time.sleep(3)
show("claimed and ours", say(), (200, '"ours"'))

A = lambda n: f"192.0.2.{n}"
show("8 requests with no account", [ask(A(1)) for _ in range(8)]); show("  counted", counted(A(1))); show("  the right one after them", ask(A(1), WORD), 200)
show("4 wrong", [ask(A(2), WRONG) for _ in range(4)]); show("  the right one after them", ask(A(2), WORD), 200)
show("4 wrong again", [ask(A(2), WRONG) for _ in range(4)]); show("  the right one after them", ask(A(2), WORD), 200); show("  counted", counted(A(2)))
show("6 wrong", [ask(A(3), WRONG) for _ in range(6)]); show("  the right one after them, from there", ask(A(3), WORD)); show("  the right one from another address", ask(A(4), WORD), 200)

say = adapter(NEW, WRONG)
was = len(fails())
show("NEW: owner asked 20 times with a wrong one", sorted({say() for _ in range(20)}), [(200, '"theirs"')])
show("NEW: failures counted in all, and for whom", fails()[was:]); show("NEW: how many", len(fails()) - was, 1); show("NEW: the right one from its address", ask("10.77.0.20", WORD), 200)
say = adapter(f"{OLD['image']}@{OLD['digest']}", WRONG)
was = len(fails())
show("OLD: owner asked 20 times with a wrong one", sorted({say() for _ in range(20)})); show("OLD: failures counted in all, and for whom", fails()[was:]); show("OLD: the right one from its address", ask("10.77.0.20", WORD))
say = adapter(NEW, WORD); shut = say(); show("NEW, right one, while its address is blocked", shut)
sh("docker", "restart", "upstream"); show("  while NZBHydra2 is away", say()[0])
for _ in range(120):
    got = say()
    if got == (200, '"ours"') or got == (200, '"theirs"'): break
    time.sleep(1)
show("  NZBHydra2 is back, the adapter was not started again", got, (200, '"ours"'))
show("every failure counted, and for whom", fails())
print("BAD:", bad) if bad else print("all as expected"); sys.exit(1 if bad else 0)
