#!/usr/bin/env python3
"""Keep the gift page's running total in step with Monzo.

Commands
  auth    One-off, run on a computer with a browser: Monzo login, saves tokens.json.
  report  Print every incoming payment since START_DATE and whether it counts.
  once    Work out the total once and publish it if it changed.
  run     Loop `once` every INTERVAL seconds (what the NAS container runs).

Settings come from environment variables (see .env.example). Standard library only.
"""
import base64, datetime as dt, json, os, secrets, sys, time, urllib.error, urllib.parse, urllib.request, webbrowser
import http.server as httpserver

API = "https://api.monzo.com"
DATA = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
TOKENS = os.path.join(DATA, "tokens.json")
OVERRIDES = os.path.join(DATA, "overrides.json")   # {"include": [tx ids], "exclude": [tx ids], "manual_pence": 0}
STATE = os.path.join(DATA, "state.json")
REVIEW = os.path.join(DATA, "review.json")         # local only: payments that did NOT match, for a human to check

CLIENT_ID = os.environ.get("MONZO_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("MONZO_CLIENT_SECRET", "")
REDIRECT = os.environ.get("MONZO_REDIRECT_URI", "http://localhost:8765/callback")
START = os.environ.get("START_DATE", "2026-12-01T00:00:00Z")
END = os.environ.get("END_DATE", "")               # optional: ignore payments after this
MATCH = [w.strip().lower() for w in os.environ.get("MATCH_WORDS", "otter").split(",") if w.strip()]
GH_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GH_REPO = os.environ.get("GITHUB_REPO", "")        # owner/name
GH_PATH = os.environ.get("GITHUB_PATH", "docs/total.json")
GH_BRANCH = os.environ.get("GITHUB_BRANCH", "main")
INTERVAL = int(os.environ.get("INTERVAL", "300"))
ALERT_URL = os.environ.get("ALERT_WEBHOOK_URL", "")  # optional HA webhook, gets {"message": ...}


def log(*a):
    print(dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def save(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)   # atomic: a crash never leaves half a refresh token


def http(method, url, data=None, headers=None, form=False):
    body = None
    headers = dict(headers or {})
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def alert(msg):
    log("ALERT:", msg)
    st = load(STATE, {})
    if st.get("last_alert") == msg:
        return  # don't repeat the same alert every 5 minutes
    st["last_alert"] = msg
    save(STATE, st)
    if ALERT_URL:
        try:
            http("POST", ALERT_URL, {"message": msg})
        except Exception as e:  # noqa: BLE001
            log("alert webhook failed:", e)


# ---------- Monzo auth ----------

def token_request(fields):
    fields.update(client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
    code, body = http("POST", API + "/oauth2/token", fields, form=True)
    if code != 200 or "access_token" not in body:
        raise RuntimeError(f"token request failed ({code}): {body.get('message') or body}")
    body["expires_at"] = time.time() + int(body.get("expires_in", 21600))
    save(TOKENS, body)
    return body


def access_token():
    t = load(TOKENS, None)
    if not t:
        raise RuntimeError("no tokens.json yet: run `monzo_sync.py auth` first")
    if time.time() > t.get("expires_at", 0) - 600:
        if not t.get("refresh_token"):
            raise RuntimeError("token expired and there is no refresh token (client must be Confidential)")
        log("refreshing Monzo token")
        t = token_request({"grant_type": "refresh_token", "refresh_token": t["refresh_token"]})
    return t["access_token"]


def monzo(path, params=None):
    url = API + path + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    code, body = http("GET", url, headers={"Authorization": "Bearer " + access_token()})
    if code != 200:
        raise RuntimeError(f"Monzo {path} failed ({code}): {body.get('code')} {body.get('message')}")
    return body


def cmd_auth():
    if not (CLIENT_ID and CLIENT_SECRET):
        sys.exit("Set MONZO_CLIENT_ID and MONZO_CLIENT_SECRET first.")
    state = secrets.token_urlsafe(16)
    got = {}
    port = urllib.parse.urlparse(REDIRECT).port or 80

    class H(httpserver.BaseHTTPRequestHandler):
        def do_GET(self):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            if q.get("state", [""])[0] == state and "code" in q:
                got["code"] = q["code"][0]
                msg = "Logged in. Now open the Monzo app and tap Allow, then come back to the terminal."
            else:
                msg = "That didn't look right. Close this tab and run auth again."
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(msg.encode())

        def log_message(self, *a):
            pass

    url = "https://auth.monzo.com/?" + urllib.parse.urlencode(
        dict(client_id=CLIENT_ID, redirect_uri=REDIRECT, response_type="code", state=state))
    print("\n1. A browser window will open. Enter your email; Monzo emails you a login link.")
    print("   Open that link ON THIS COMPUTER (or copy it into this browser).\n   " + url + "\n")
    webbrowser.open(url)
    srv = httpserver.HTTPServer(("127.0.0.1", port), H)
    while "code" not in got:
        srv.handle_request()
    token_request({"grant_type": "authorization_code", "redirect_uri": REDIRECT, "code": got["code"]})
    print("2. Open the Monzo app: there's a request to allow data access. Tap Allow.")
    for _ in range(60):
        code, body = http("GET", API + "/accounts?account_type=uk_retail",
                          headers={"Authorization": "Bearer " + access_token()})
        if code == 200:
            print("   Approved. Accounts:", ", ".join(a.get("description", a["id"]) for a in body.get("accounts", [])))
            print("\nDone. tokens.json saved in", DATA)
            return
        time.sleep(5)
    sys.exit("Didn't see the approval within 5 minutes. Run auth again.")


# ---------- the total ----------

def incoming_since_start():
    accounts = monzo("/accounts", {"account_type": "uk_retail"})["accounts"]
    acct = next(a for a in accounts if not a.get("closed"))
    txs, since = [], START
    while True:
        page = monzo("/transactions", {"account_id": acct["id"], "since": since, "limit": 100})["transactions"]
        txs += page
        if len(page) < 100:
            break
        since = page[-1]["id"]
    out = []
    for t in txs:
        if t.get("amount", 0) <= 0 or t.get("decline_reason"):
            continue
        if END and t.get("created", "") > END:
            continue
        out.append(t)
    return out


def text_of(t):
    bits = [t.get("description", ""), t.get("notes", ""), (t.get("counterparty") or {}).get("name", "")]
    bits += [str(v) for v in (t.get("metadata") or {}).values()]
    return " ".join(bits).lower()


def matches(t, ov):
    if t["id"] in ov.get("exclude", []):
        return False
    if t["id"] in ov.get("include", []):
        return True
    note = " ".join([t.get("description", ""), t.get("notes", "")] + [str(v) for v in (t.get("metadata") or {}).values()]).lower()
    return any(w in note for w in MATCH)


def compute():
    ov = load(OVERRIDES, {})
    txs = incoming_since_start()
    hits = [t for t in txs if matches(t, ov)]
    total = sum(t["amount"] for t in hits) + int(ov.get("manual_pence", 0))
    count = len(hits) + int(ov.get("manual_count", 0))
    review = [dict(id=t["id"], created=t["created"], pounds=t["amount"] / 100,
                   description=t.get("description"), notes=t.get("notes"),
                   from_=(t.get("counterparty") or {}).get("name"), scheme=t.get("scheme"))
              for t in txs if t not in hits]
    save(REVIEW, review)
    return total, count, txs, hits


def publish(total, count):
    if not (GH_TOKEN and GH_REPO):
        log("GITHUB_TOKEN/GITHUB_REPO not set; not publishing")
        return
    url = f"https://api.github.com/repos/{GH_REPO}/contents/{GH_PATH}"
    h = {"Authorization": "Bearer " + GH_TOKEN, "Accept": "application/vnd.github+json",
         "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "gift-pot-sync"}
    code, cur = http("GET", url + "?ref=" + GH_BRANCH, headers=h)
    sha = cur.get("sha") if code == 200 else None
    doc = {"total_pence": total, "count": count,
           "updated": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")}
    payload = {"message": f"Pot total: £{total / 100:.2f} from {count}", "branch": GH_BRANCH,
               "content": base64.b64encode((json.dumps(doc) + "\n").encode()).decode()}
    if sha:
        payload["sha"] = sha
    code, body = http("PUT", url, payload, headers=h)
    if code not in (200, 201):
        raise RuntimeError(f"GitHub update failed ({code}): {body.get('message')}")
    log(f"published £{total / 100:.2f} from {count}")


def cmd_once():
    total, count, _, _ = compute()
    st = load(STATE, {})
    if (st.get("total"), st.get("count")) != (total, count):
        publish(total, count)
        st.update(total=total, count=count)
        save(STATE, st)
    else:
        log(f"no change (£{total / 100:.2f} from {count})")
    if st.get("last_alert"):
        st.pop("last_alert")
        save(STATE, st)


def cmd_report():
    total, count, txs, hits = compute()
    for t in txs:
        mark = "COUNTED" if t in hits else "skipped"
        print(f"{mark:8} £{t['amount'] / 100:8.2f}  {t['created'][:16]}  {t['id']}  "
              f"desc={t.get('description')!r} notes={t.get('notes')!r} scheme={t.get('scheme')}")
    print(f"\nTotal £{total / 100:.2f} from {count} payments")


def cmd_run():
    log(f"syncing every {INTERVAL}s, matching {MATCH} since {START}")
    while True:
        try:
            cmd_once()
        except Exception as e:  # noqa: BLE001
            msg = str(e)
            if "token" in msg.lower() or "401" in msg or "403" in msg or "unauthor" in msg.lower():
                alert("Gift pot: Monzo needs re-approving. " + msg)
            else:
                log("error:", msg)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    cmds = {"auth": cmd_auth, "once": cmd_once, "run": cmd_run, "report": cmd_report}
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        sys.exit(__doc__)
    cmds[sys.argv[1]]()
