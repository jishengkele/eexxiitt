"""Run only in a disposable KR VM with a private IPv4 on its default interface."""
import hashlib
import http.client
import json
import os
import ssl
import subprocess as sp

assert __debug__ and os.getenv("SHLII_DISPOSABLE_VM") == "yes"
assert sp.call(["systemctl", "is-active", "--quiet", "shlii-panel"]) != 0
bind = json.loads(sp.check_output(["ip", "-j", "-4", "route", "get", "1.1.1.1"]))[0]["prefsrc"]
domain = "sg.lab.test"
port = 9477
cli = ["shliiexit", "web"]
assert not bind.startswith("127.")


def start(external, value=domain, valid=True):
    result = sp.run(cli + [str(port), "--minutes", "10"], capture_output=True, text=True,
                    env=dict(os.environ, SHLII_IP=bind, SHLII_DOMAIN=value, SHLII_EXTERNAL_PORT=external))
    assert (result.returncode == 0) == valid
    if not valid:
        return
    url = domain + (":" + external if external != "443" else "")
    assert "https://" + url in result.stdout
    assert url in sp.check_output(cli + ["status"], text=True)
    return result.stdout.split()[-3], result.stdout.split()[-1], url


def post(host, origin, credential, cookie="", marker=True):
    c = http.client.HTTPSConnection(bind, port, timeout=6, context=ssl._create_unverified_context())
    c.connect()
    assert hashlib.sha256(c.sock.getpeercert(True)).hexdigest() == fingerprint
    headers = {"Content-Type": "application/json", "Host": host, "Cookie": cookie,
               "X-Forwarded-Host": allowed, "X-Forwarded-Proto": "https"}
    if origin:
        headers["Origin"] = origin
    if marker:
        headers["X-Shlii"] = "1"
    body = dict(op="status") if cookie else dict(op="login", token=credential)
    c.request("POST", "/api", json.dumps(body), headers)
    r = c.getresponse()
    data = r.read()
    return r.status, r.getheader("Set-Cookie", "").split(";")[0], data


try:
    for external in ("49477", "443"):
        fingerprint, token, allowed = start(external, domain.upper())
        origin = "https://" + allowed
        for invalid in ["*.test", "a@sg.lab.test", "https://sg.lab.test", "a.test\nIP=x", "sg.lab.test:9477"]:
            start(external, invalid, False)
        start("65536", valid=False)
        for host, source, marker in [
            ("evil.test", "https://evil.test", True),
            (allowed + ".evil.test", origin, True),
            (domain + ":9477", origin, True),
            (allowed, "https://" + bind + ":9477", True),
            (allowed, "http://" + allowed, True),
            (allowed, "", True),
            (allowed, "null", True),
            (allowed, origin, False),
        ]:
            status, _, body = post(host, source, token, marker=marker)
            assert status == 403 and json.loads(body)["code"] in ("panel_host", "panel_origin")
        assert post(allowed, origin, "wrong")[0] == 403
        assert post(allowed, origin, token)[0] == 403
        sp.check_call(cli + ["unban", bind])
        status, cookie, _ = post(allowed, origin, token)
        assert status == 200 and cookie
        assert post(allowed, origin, token)[0] == 403
        assert post(allowed, origin, "", cookie)[0] == 200
        local = f"{bind}:{port}"
        assert post(local, "https://" + local, "", cookie)[0] == 403
        sp.check_call(cli + ["stop"])
        print("PASS approved authority, origin, input, replay and session", external)
finally:
    sp.check_call(cli + ["stop"])
