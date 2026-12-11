"""Cases built to show where Web-Guard stops working. Each is one saved response or certificate
with one twist. 'Should warn' is what a careful reviewer would want. Certificates come from a
throwaway practice authority made with the local openssl; nothing goes online."""
import json
import os
import random
import tempfile
from datetime import datetime, timedelta, timezone

from . import scan, simulate

GOOD = [("Content-Type", "text/html; charset=utf-8"), ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
        ("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"),
        ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "strict-origin-when-cross-origin")]


def _dump(headers, body="", url="https://shop.example.org/"):
    return f"# url: {url}\n" + simulate.block(200, "OK", headers, "HTTP/2") + body


def _swap(name, value):
    return [(k, v) for k, v in GOOD if k.lower() != name.lower()] + ([(name, value)] if value else [])


def _har(req_headers, resp_headers, url="https://api.example.org/me"):
    entry = {"request": {"method": "GET", "url": url, "headers": [{"name": k, "value": v} for k, v in req_headers]},
             "response": {"status": 200, "headers": [{"name": k, "value": v} for k, v in resp_headers]}}
    return json.dumps({"log": {"version": "1.2", "entries": [entry]}})


def _certs(tmp):
    """A trusted practice chain, plus one leaf that the authority has since revoked."""
    ca = simulate.CA(os.path.join(tmp, "ca"))
    rnd = random.Random(5)
    now = datetime.now(timezone.utc)
    good = simulate.make_cert(ca, "shop.example.org", None, rnd, now)
    bad = simulate.make_cert(ca, "shop.example.org", None, rnd, now)
    leaf = os.path.join(tmp, "revoked-leaf.pem")
    with open(leaf, "w") as fh:
        fh.write(bad.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")
    simulate._run("ca", "-config", "ca.cnf", "-revoke", leaf, "-cert", "int.pem", "-keyfile", "int.key", "-crl_reason", "keyCompromise", cwd=ca.d)
    simulate._run("ca", "-config", "ca.cnf", "-gencrl", "-out", "int.crl", "-cert", "int.pem", "-keyfile", "int.key", "-crldays", "7", cwd=ca.d)
    return good, bad, ca.pem("root.pem")


def cases(tmp):
    good_cert, revoked, root = _certs(tmp)
    yield ("Well-set site: strict headers and a valid chain", False, {"shop.example.org.txt": _dump(GOOD), "shop.example.org.pem": good_cert}, root)
    yield ("Strict CSP that keeps 'unsafe-inline' only for old browsers (nonce + strict-dynamic)", False,
           {"shop.example.org.txt": _dump(_swap("Content-Security-Policy", "script-src 'nonce-r4nd0m' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"))}, None)
    yield ("CORS that copies any Origin back, saved from the browser with Origin: https://evil.example", True,
           {"api.example.org.har": _har([("Origin", "https://evil.example")], GOOD + [("Access-Control-Allow-Origin", "https://evil.example"), ("Access-Control-Allow-Credentials", "true")])}, None)
    yield ("Certificate the authority has revoked (key leaked)", True, {"shop.example.org.pem": revoked}, root)
    yield ("CSP allows a whole public CDN (cdnjs) that hosts old AngularJS, a known way around CSP", True,
           {"shop.example.org.txt": _dump(_swap("Content-Security-Policy", "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; object-src 'none'; frame-ancestors 'self'"))}, None)
    yield ("Same copied-back CORS, saved with curl and no Origin header", True,
           {"api.example.org.txt": _dump(GOOD + [("Access-Control-Allow-Origin", "https://shop.example.org"), ("Access-Control-Allow-Credentials", "true"), ("Vary", "Origin")], url="https://api.example.org/me")}, None)
    yield ("Session cookie set by JavaScript (document.cookie) without Secure", True,
           {"shop.example.org.txt": _dump(GOOD, "<script>document.cookie='session=abc123; path=/'</script>")}, None)
    yield ("CSP set in a <meta> tag instead of a header (works for scripts)", False,
           {"shop.example.org.txt": _dump(_swap("Content-Security-Policy", None) + [("X-Frame-Options", "SAMEORIGIN")],
                                          "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self'; object-src 'none'\">")}, None)
    yield ("Home page is fine but the saved file is the only page: /account has no headers at all", True,
           {"shop.example.org.txt": _dump(GOOD)}, None)
    yield ("Server still accepts TLS 1.0 and RC4 (good certificate, good headers)", True,
           {"shop.example.org.txt": _dump(GOOD), "shop.example.org.pem": good_cert}, root)


def run():
    with tempfile.TemporaryDirectory(prefix="webguard-hard-") as tmp:
        for i, (what, should, files, trust) in enumerate(cases(tmp)):
            d = os.path.join(tmp, f"case{i}")
            os.makedirs(d)
            for name, text in files.items():
                with open(os.path.join(d, name), "w") as fh:
                    fh.write(text)
            tpath = None
            if trust:
                tpath = os.path.join(tmp, f"trust{i}.pem")
                with open(tpath, "w") as fh:
                    fh.write(trust)
            fs, _, _, _ = scan.run([d], trust_path=tpath)
            serious = [f for f in fs if f.severity in ("high", "medium")]
            said = "; ".join(sorted({f"{f.severity}: {f.rule}" for f in serious})) or "nothing"
            yield what, should, said, bool(serious) == should


def render():
    out = ["| Case | Should warn? | Web-Guard said | Right? |", "|---|---|---|---|"]
    for what, should, said, ok in run():
        out.append(f"| {what} | {'yes' if should else 'no'} | {said} | {'yes' if ok else 'no'} |")
    return "\n".join(out)
