#!/usr/bin/env python3
"""Enable Security Onion detections (Sigma or Suricata rules) by publicId, through SOC's API.

    python so-enable-detections.py                 # every "so_rules" id of the EVTX samples
    python so-enable-detections.py <publicId> ...  # only these

Does what SOC > Detections does when you switch a rule on, so SO itself writes the rule files
(e.g. /opt/so/rules/elastalert/rules/<publicId>.yml). Never edit the so-detection index by hand.

Run on the SO VM (default URL https://localhost) or from Kali (SO_URL=https://10.0.2.6).
Asks for the SOC login (the e-mail you sign in with) and password; SO_USER sets the e-mail.
Standard library only (Python 3.9+): SO is Salt-managed, nothing is pip-installed there.

How SOC's API is reached without a browser (read from the browser's requests and SOC's source,
github.com/Security-Onion-Solutions/securityonion-soc, server/detectionhandler.go):
  1. Log in with Kratos, SO's login service: the same "browser flow" the login page uses.
     It leaves a session cookie (ory_kratos_session) in the cookie jar.
  2. GET /api/info returns "srvToken": SOC wants it in an X-Srv-Token header on every change.
  3. GET /api/detection/public/<publicId> finds each rule (its internal id and its state).
  4. POST /api/detection/bulk/enable {"ids": [...]} enables them all. SOC answers 202 at once
     and does the work in the background, so the script checks the rules again afterwards.
SO's own Connect API (API clients with tokens) would be cleaner, but it needs a Pro license.
"""
import getpass
import http.cookiejar
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVTX_JSON = HERE / "evtx-selected-samples.json"
SO_URL = os.environ.get("SO_URL", "https://localhost").rstrip("/")


def main():
    # Which rules: the ids given, or every so_rules id of the EVTX samples (each once)
    ids = sys.argv[1:] or sorted({i for s in json.loads(EVTX_JSON.read_text(encoding="utf-8"))["samples"]
                                  for i in s.get("so_rules", [])})
    if not ids:
        sys.exit("No publicIds given and none in the EVTX JSON.")
    print(f"{len(ids)} detection(s) to enable on {SO_URL}")

    api = SocApi(SO_URL)
    user = os.environ.get("SO_USER") or input("SOC login (e-mail): ").strip()
    api.login(user, getpass.getpass("Password: "))

    # Find each rule. Not found = not in SO's ruleset (e.g. a med/low Sigma rule).
    to_enable, missing = {}, []
    for pid in ids:
        det = api.detection(pid)
        if det is None:
            missing.append(pid)
            print(f"  NOT IN SO  {pid}")
        elif det.get("isEnabled"):
            print(f"  enabled    {pid}  {det.get('title', '')}")
        else:
            to_enable[pid] = det
            print(f"  DISABLED   {pid}  {det.get('title', '')}")
    if not to_enable:
        print("\nNothing to enable.")
        return

    # One bulk request with the internal ids (the "id" field, not the publicId)
    r = api.call("POST", "/api/detection/bulk/enable", {"ids": [d["id"] for d in to_enable.values()]})
    print(f"\nSOC accepted {r.get('count', '?')} detection(s); waiting for it to apply them...")

    # Check again until all are enabled (SOC writes them one by one in the background)
    pending = set(to_enable)
    for _ in range(12):  # up to about a minute
        time.sleep(5)
        pending = {pid for pid in pending if not (api.detection(pid) or {}).get("isEnabled")}
        if not pending:
            break
    for pid, det in to_enable.items():
        print(f"  {'STILL OFF ' if pid in pending else 'enabled   '} {pid}  {det.get('title', '')}")
    if pending or missing:
        sys.exit(f"\n{len(pending)} still disabled, {len(missing)} not in SO.")
    print("\nDone. ElastAlert picks the Sigma rules up within a few minutes"
          " (check: sudo ls /opt/so/rules/elastalert/rules/ | grep <publicId>).")


class SocApi:
    """A logged-in SOC session: a cookie jar plus the X-Srv-Token header."""

    def __init__(self, base):
        self.base = base
        # SO's certificate is self-signed and issued for its host name, not for localhost or
        # the IP, so it can't be verified here. Acceptable inside the lab's private networks.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=ctx), KeepMethodRedirect())
        self.srv_token = None
        self.last_url = None  # where the last request really ended, after redirects

    def call(self, method, path, body=None, ok_404=False):
        """Send a request and return the JSON answer (None for an empty one or a 404 if ok_404)."""
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.srv_token:
            headers["X-Srv-Token"] = self.srv_token
        req = urllib.request.Request(self.base + path, method=method, headers=headers,
                                     data=None if body is None else json.dumps(body).encode())
        try:
            with self.opener.open(req, timeout=30) as r:
                text = r.read().decode()
                self.last_url = r.geturl()
        except urllib.error.HTTPError as e:
            if ok_404 and e.code == 404:
                return None
            where = f" (to {e.headers.get('Location')})" if e.headers.get("Location") else ""
            sys.exit(f"{method} {self.base}{path}: HTTP {e.code}{where} {e.read().decode(errors='replace')[:300]}")
        return json.loads(text) if text.strip() else None

    def login(self, user, password):
        # Kratos browser flow: start a login flow (sets a CSRF cookie and returns a csrf_token
        # inside the form description), then post the form to it. Accept: JSON makes Kratos
        # answer with JSON instead of redirecting to the login page.
        flow = self.call("GET", "/auth/self-service/login/browser")
        # SO's nginx redirects requests to the address SO was set up with (e.g. from localhost
        # to https://10.0.2.6). The login cookies belong to that address, so keep using it.
        parts = urllib.parse.urlsplit(self.last_url or self.base)
        if f"{parts.scheme}://{parts.netloc}" != self.base:
            self.base = f"{parts.scheme}://{parts.netloc}"
            print(f"SO redirected to {self.base}: using that address.")
        csrf =next((n["attributes"].get("value") for n in flow["ui"]["nodes"]
                     if n.get("attributes", {}).get("name") == "csrf_token"), "")
        self.call("POST", f"/auth/self-service/login?flow={flow['id']}",
                  {"method": "password", "identifier": user, "password": password, "csrf_token": csrf})
        info = self.call("GET", "/api/info")
        self.srv_token = (info or {}).get("srvToken")
        if not self.srv_token:
            sys.exit("Logged in, but /api/info gave no srvToken: can't make changes.")
        print("Logged in to SOC.")

    def detection(self, public_id):
        return self.call("GET", f"/api/detection/public/{public_id}", ok_404=True)


class KeepMethodRedirect(urllib.request.HTTPRedirectHandler):
    """Follow 307/308 redirects for POST and PUT too, with the same method and body.

    urllib only follows them for GET; a 307 on a POST ends up as an error. req.headers holds our
    own headers only (not the Cookie header), so the cookie jar adds the right cookies for the
    new address.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if code in (307, 308):
            return urllib.request.Request(newurl, data=req.data, headers=dict(req.headers),
                                          method=req.get_method())
        return super().redirect_request(req, fp, code, msg, headers, newurl)


if __name__ == "__main__":
    main()
