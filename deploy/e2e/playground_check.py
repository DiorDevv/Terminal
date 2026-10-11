#!/usr/bin/env python3
"""Playground scenario: the things an administrator does most, checked through the
REAL Squid of scripts/playground.sh. Run it with:

    scripts/playground.sh test

Every step goes through a real proxy request (curl -x), not just the panel's own
answer: block a site and see the 403, unblock it, sign in as a proxy user from a
"LAN" address, switch that account off, and compare the panel's "why?" tester and
its statistics with what Squid really did. Everything the script creates is removed
at the end, even when a check fails. Needs internet for the two example sites; the
proxy-user part uses a local origin and works offline.

Add your own checks at the bottom of a section: `check(name, condition, detail)`.
"""
import atexit, http.cookiejar, http.server, json, os, subprocess, sys, threading, time
import urllib.error, urllib.request

PANEL = os.environ["PG_PANEL"]
PASSWORD = os.environ["PG_PASSWORD"]
PROXY_PORT = os.environ["PG_PROXY_PORT"]
PG_DIR = os.environ["PG_DIR"]
LAN_IP = os.environ.get("PG_LAN_IP") or ""
ACCESS_LOG = os.path.join(PG_DIR, "log", "access.log")
CONF = os.path.join(PG_DIR, "etc", "squid.conf")

SITE_BLOCKED = "example.com"      # the one we block ...
SITE_OTHER = "example.org"        # ... and one that must stay reachable
ORIGIN_PORT = 18083               # local origin for the proxy-user part
ALICE, ALICE_PW, ALICE_PW2 = "pg_alice", "alicepass-1", "alicepass-2"
# Squid remembers a successful login for the panel's credentialsttl (10 seconds in the
# playground, 1 minute by default); a deleted account or an old password keeps working
# that long, so those checks wait for it.
REVOKE_WAIT = 45
REAPPLY_CACHE_MEM = "48 MB"       # a setting the package-upgrade check makes and expects back
STOCK = os.path.join(PG_DIR, "etc", "squid.conf.stock")
fails, skipped = [], []


class Client:
    def __init__(self):
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method, path, body=None):
        req = urllib.request.Request(PANEL + "/api" + path, method=method)
        req.add_header("Content-Type", "application/json")
        req.add_header("Origin", PANEL.replace("127.0.0.1", "localhost"))
        req.add_header("X-Requested-With", "squidadmin")
        data = json.dumps(body).encode() if body is not None else None
        try:
            with self.op.open(req, data, timeout=60) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw or b"{}")
            except ValueError:
                return e.code, {"raw": raw.decode(errors="replace")}


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"   [{detail}]" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def skip(name, why):
    print(f"SKIP  {name}   [{why}]")
    skipped.append(name)


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()


def wait_for(pred, timeout=10, step=0.3):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if pred():
            return True
        time.sleep(step)
    return False


def code(url, via="127.0.0.1", user=None, password=None):
    """HTTP status of one request through the playground Squid (0 when curl failed)."""
    auth = f"--proxy-user {user}:{password}" if user else ""
    out = sh(f"curl -s -m 15 -o /dev/null -x http://{via}:{PROXY_PORT} {auth} -w '%{{http_code}}' {url}")
    return int(out) if out.isdigit() else 0


def conf():
    return open(CONF).read()


# ------------------------------------------------------------------ setup
admin = Client()
s, r = admin.call("POST", "/auth/login", {"username": "admin", "password": PASSWORD})
if s != 200:
    sys.exit(f"cannot sign in to the panel as admin ({s} {r}): is the playground running?")


def cleanup():
    admin.call("DELETE", f"/squid/blacklist/{SITE_BLOCKED}")
    admin.call("DELETE", f"/squid/users/{ALICE}")
    s, r = admin.call("GET", "/squid/settings")
    if s == 200 and any(v["key"] == "cache_mem" and v["source"] == "panel" and v["values"] == [REAPPLY_CACHE_MEM] for v in r.get("settings", [])):
        admin.call("PUT", "/squid/settings", {"reset": ["cache_mem"]})


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"playground origin\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


atexit.register(cleanup)
cleanup()

print("== the playground itself")
s, r = admin.call("GET", "/system/check")
bad = [c["id"] for c in r.get("checks", []) if c["status"] == "fail"]
check("the panel's system check finds nothing broken", s == 200 and not bad, f"failing: {bad}")
s, r = admin.call("GET", "/squid/status")
check("the panel sees Squid running", s == 200 and r.get("running") is True, str(r))

internet = code(f"http://{SITE_BLOCKED}/") == 200 and code(f"http://{SITE_OTHER}/") == 200

# ---------------------------------------------------------- blocking a site
print("== blocking a site")
if not internet:
    skip("blocking and unblocking a real site", f"cannot reach http://{SITE_BLOCKED}/ and http://{SITE_OTHER}/ through the proxy")
else:
    check(f"before blocking, {SITE_BLOCKED} opens", code(f"http://{SITE_BLOCKED}/") == 200)
    check(f"before blocking, {SITE_OTHER} opens", code(f"http://{SITE_OTHER}/") == 200)
    conf_before = conf()

    s, r = admin.call("POST", "/squid/blacklist", {"domain": SITE_BLOCKED})
    check("the panel blocks the domain and reloads Squid", s == 200 and r.get("reloaded") is True, str(r))
    check(f"{SITE_BLOCKED} is refused with 403", wait_for(lambda: code(f"http://{SITE_BLOCKED}/") == 403), str(code(f"http://{SITE_BLOCKED}/")))
    check(f"its subdomain www.{SITE_BLOCKED} is refused too", code(f"http://www.{SITE_BLOCKED}/") == 403)
    check(f"{SITE_OTHER} is not affected", code(f"http://{SITE_OTHER}/") == 200)
    check("the refusal is in Squid's own log (TCP_DENIED)", any(SITE_BLOCKED in l and "TCP_DENIED" in l for l in open(ACCESS_LOG).read().splitlines()[-40:]))

    for host, want in ((SITE_BLOCKED, "deny"), (SITE_OTHER, "allow")):
        s, v = admin.call("POST", "/squid/access/test", {"src_ip": "127.0.0.1", "url": f"http://{host}/", "method": "GET"})
        check(f"the panel's 'why?' tester says {want} for {host}, as Squid did", s == 200 and v.get("decision") == want, str(v.get("decision")))

    def shown_in_stats():
        s, v = admin.call("GET", "/monitor/denied")
        return s == 200 and SITE_BLOCKED in json.dumps(v)
    check("the blocked request shows up in the panel's statistics (denied list)", wait_for(shown_in_stats, 25, 1))

    s, r = admin.call("DELETE", f"/squid/blacklist/{SITE_BLOCKED}")
    check("the panel unblocks it", s == 200 and r.get("reloaded") is True, str(r))
    check(f"{SITE_BLOCKED} opens again", wait_for(lambda: code(f"http://{SITE_BLOCKED}/") == 200))
    check("squid.conf is byte-for-byte what it was before (no residue)", conf() == conf_before)

# -------------------------------------------------------- a proxy user (LAN)
print("== a proxy user signing in from a LAN address")
if not LAN_IP:
    skip("proxy user over the LAN address", "this machine has no LAN address (hostname -I is empty)")
else:
    origin = http.server.ThreadingHTTPServer(("0.0.0.0", ORIGIN_PORT), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    atexit.register(origin.shutdown)
    URL = f"http://{LAN_IP}:{ORIGIN_PORT}/"
    lan = lambda user=None, pw=None: code(URL, via=LAN_IP, user=user, password=pw)

    s, r = admin.call("POST", "/squid/users", {"username": ALICE, "password": ALICE_PW})
    check("the panel creates a proxy user", s == 200, str(r))
    check("with the right password she gets through", wait_for(lambda: lan(ALICE, ALICE_PW) == 200), str(lan(ALICE, ALICE_PW)))
    check("with a wrong password she is asked to log in again (407)", lan(ALICE, "wrong-password") == 407)
    check("anonymous over the LAN address is asked to log in (407)", lan() == 407)
    check("from 127.0.0.1 nobody is asked to log in (stock 'allow localhost')", code(URL) == 200)

    s, r = admin.call("PUT", f"/squid/proxy-users/{ALICE}", {"disabled": True, "note": "playground: switched off"})
    check("the panel switches her account off", s == 200 and r.get("reloaded") is True, str(r))
    check("she now gets a plain 403, not a login loop", wait_for(lambda: lan(ALICE, ALICE_PW) == 403), str(lan(ALICE, ALICE_PW)))
    s, r = admin.call("PUT", f"/squid/proxy-users/{ALICE}", {"disabled": False})
    check("switching her back on works", s == 200 and wait_for(lambda: lan(ALICE, ALICE_PW) == 200))

    s, r = admin.call("POST", "/squid/users", {"username": ALICE, "password": ALICE_PW2})
    check("the panel replaces her password", s == 200, str(r))
    check("the new password works at once", wait_for(lambda: lan(ALICE, ALICE_PW2) == 200), str(lan(ALICE, ALICE_PW2)))
    check("the old password stops working (once Squid's login cache expires)", wait_for(lambda: lan(ALICE, ALICE_PW) == 407, REVOKE_WAIT, 1), str(lan(ALICE, ALICE_PW)))

    s, r = admin.call("DELETE", f"/squid/users/{ALICE}")
    check("the panel deletes her", s == 200, str(r))
    check("and her password stops working (once Squid's login cache expires)", wait_for(lambda: lan(ALICE, ALICE_PW2) == 407, REVOKE_WAIT, 1), str(lan(ALICE, ALICE_PW2)))

    ttl = [l for l in conf().splitlines() if l.startswith("auth_param basic credentialsttl")]
    check("squid.conf keeps the login cache short (a deleted account cannot linger for hours)", ttl and "2 hours" not in ttl[0], str(ttl))
    s, r = admin.call("GET", "/system/check")
    ttl_check = [c for c in r.get("checks", []) if c["id"] == "auth_cache_ttl"]
    check("the panel's system check agrees the login cache is short", s == 200 and ttl_check and ttl_check[0]["status"] == "ok", str(ttl_check))

# ------------------------------------------- a package upgrade replaces squid.conf
print("== a package upgrade replaces squid.conf")
if not LAN_IP:
    skip("re-applying after squid.conf was replaced", "this machine has no LAN address (hostname -I is empty)")
elif not os.path.exists(STOCK):
    skip("re-applying after squid.conf was replaced", "no etc/squid.conf.stock: playground made by an older script (scripts/playground.sh reset)")
else:
    lan = lambda user=None, pw=None: code(URL, via=LAN_IP, user=user, password=pw)
    s, r = admin.call("POST", "/squid/users", {"username": ALICE, "password": ALICE_PW})
    check("setup: a proxy user", s == 200, str(r))
    s, r = admin.call("PUT", "/squid/settings", {"values": {"cache_mem": [REAPPLY_CACHE_MEM]}})
    check("setup: a setting changed through the panel", s == 200 and r.get("reloaded") is True, str(r))
    check("setup: she gets through", wait_for(lambda: lan(ALICE, ALICE_PW) == 200), str(lan(ALICE, ALICE_PW)))
    configured = conf()

    # What apt does when the maintainer's version is chosen: new file, squid restarted.
    open(CONF, "w").write(open(STOCK).read())
    sh(f"{os.path.join(PG_DIR, 'etc', 'squid-playground')} -k reconfigure")
    lost = wait_for(lambda: lan(ALICE, ALICE_PW) != 200, 10, 0.2)
    if lost:
        check("right after the replacement her login no longer works (the panel's config is gone)", True)
    else:
        skip("seeing the outage", "the panel re-applied before the proxy could be asked")

    check("within seconds the panel puts its configuration back and she gets through again",
          wait_for(lambda: lan(ALICE, ALICE_PW) == 200, 30, 0.5), str(lan(ALICE, ALICE_PW)))
    check("squid.conf is exactly what the panel had configured", conf() == configured)
    s, r = admin.call("GET", "/squid/history")
    comments = [v["comment"] for v in (r if isinstance(r, list) else r.get("versions", []))][:2]
    check("the history shows the replaced file and the re-apply", len(comments) == 2
          and comments[0].startswith("panel configuration re-applied") and comments[1].startswith("changed outside the panel"), str(comments))
    # The report goes out once Squid has been seen to stay up with the new config.
    def notices():
        s, r = admin.call("GET", "/monitor/alerts")
        return [e for e in r.get("events", []) if e["key"] == "config_reapplied" and e["kind"] == "notice"]
    check("an alert tells the administrator what happened", wait_for(lambda: notices(), 15, 0.5), str(notices()[:1]))
    def audited():
        s, r = admin.call("GET", "/audit")
        return any(e.get("action") == "squid.conf re-applied" and e.get("username") == "system" for e in r.get("entries", []))
    check("the audit log records it", wait_for(audited, 15, 0.5))
    s, r = admin.call("GET", "/squid/drift")
    check("afterwards the panel reports no drift", s == 200 and r.get("detected") is False, str(r))

print()
if fails:
    print(f"{len(fails)} check(s) FAILED: " + "; ".join(fails))
    sys.exit(1)
print("all checks passed" + (f" ({len(skipped)} skipped)" if skipped else ""))
