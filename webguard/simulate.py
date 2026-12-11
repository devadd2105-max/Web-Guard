"""Practice websites with planted weaknesses: saved headers for each site, and a certificate
chain made with the local openssl command under a practice CA (nothing is published or served).

Good sites vary the way real ones do (strict CSP with nonces, CSP with an allow-list, framing
blocked by X-Frame-Options or frame-ancestors, cookies with and without __Host-), so a checker
that only memorises one good shape will raise false alarms."""
import json
import os
import random
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone

WORDS = ["shop", "portal", "news", "school", "clinic", "bank", "travel", "library", "games", "forum", "docs", "status", "mail", "cloud"]
HEADER_PLANTS = ["hsts-missing", "hsts-short", "hsts-off", "csp-missing", "csp-report-only", "csp-unsafe-inline", "csp-wide-scripts",
                 "csp-unsafe-eval", "clickjacking", "nosniff-missing", "version-leak", "https-to-http", "plain-http", "cookie-not-secure",
                 "cookie-not-httponly", "cookie-samesite-none", "cookie-over-http", "cookie-prefix", "cors-null", "cors-wildcard-credentials",
                 "referrer-leaky"]
CERT_PLANTS = ["cert-expired", "cert-expiring", "cert-not-yet-valid", "cert-wrong-host", "cert-self-signed", "cert-weak-key",
               "cert-weak-signature", "cert-incomplete-chain", "cert-too-long", "cert-leaf-is-ca", "cert-untrusted-root", "cert-chain-order"]
# Planting one thing can rightly cause another finding as well.
ALSO = {"cookie-over-http": {"plain-http"}, "https-to-http": {"plain-http"}}


def family(p):
    if p in ("plain-http", "https-to-http", "cookie-over-http"):
        return "http"
    return "cert" if p.startswith("cert-") else p.split("-")[0]
SEV_MIN = {"hsts-short": "low", "csp-unsafe-eval": "low", "nosniff-missing": "low", "version-leak": "low", "referrer-leaky": "low",
           "cert-chain-order": "low"}

OPENSSL_CA = """[ca]
default_ca = d
[d]
dir = {d}
database = {d}/index.txt
new_certs_dir = {d}/new
serial = {d}/serial
policy = p
default_md = sha256
copy_extensions = none
unique_subject = no
[p]
commonName = supplied
"""


def _run(*args, cwd=None):
    subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=cwd)


def _stamp(t):
    return t.strftime("%Y%m%d%H%M%SZ")


class CA:
    """A practice root and intermediate, kept in a temporary folder."""

    def __init__(self, d, name="Web-Guard Practice"):
        self.d = d
        os.makedirs(os.path.join(d, "new"), exist_ok=True)
        open(os.path.join(d, "index.txt"), "w").close()
        with open(os.path.join(d, "serial"), "w") as fh:
            fh.write("1000\n")
        with open(os.path.join(d, "ca.cnf"), "w") as fh:
            fh.write(OPENSSL_CA.format(d=d))
        self.ext(os.path.join(d, "ca.ext"), "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
        _run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "root.key", "-out", "root.pem",
             "-days", "3650", "-subj", f"/O={name}/CN={name} Root", cwd=d)
        _run("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "int.key", "-out", "int.csr",
             "-subj", f"/O={name}/CN={name} Issuing CA", cwd=d)
        self.sign("int.csr", "int.pem", "root", "ca.ext", datetime.now(timezone.utc) - timedelta(days=400), datetime.now(timezone.utc) + timedelta(days=2000))

    @staticmethod
    def ext(path, text):
        with open(path, "w") as fh:
            fh.write(text)

    def sign(self, csr, out, by, ext, start, end, md="sha256"):
        _run("ca", "-batch", "-config", "ca.cnf", "-in", csr, "-out", out, "-cert", f"{by}.pem", "-keyfile", f"{by}.key", "-extfile", ext,
             "-startdate", _stamp(start), "-enddate", _stamp(end), "-md", md, "-notext", cwd=self.d)

    def pem(self, name):
        with open(os.path.join(self.d, name)) as fh:
            return fh.read()


def make_cert(ca, host, plant, rnd, now):
    d = ca.d
    tag = f"{host}-{rnd.randrange(10**9)}"
    key = ["-newkey", "rsa:1024"] if plant == "cert-weak-key" else (["-newkey", "rsa:2048"] if rnd.random() < .4 else
                                                                      ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
    names = [host, f"www.{host}"] if rnd.random() < .6 else [f"*.{host.split('.', 1)[1]}", host.split(".", 1)[1]]
    if plant == "cert-wrong-host":
        names = [f"other{rnd.randrange(99)}.{host.split('.', 1)[1]}"]
    if plant == "cert-self-signed":
        _run("req", "-x509", *key, "-nodes", "-keyout", f"{tag}.key", "-out", f"{tag}.pem", "-days", "90", "-subj", f"/CN={host}",
             "-addext", "subjectAltName=" + ",".join(f"DNS:{n}" for n in names), cwd=d)
        return ca.pem(f"{tag}.pem")
    _run("req", "-new", *key, "-nodes", "-keyout", f"{tag}.key", "-out", f"{tag}.csr", "-subj", f"/CN={names[0]}", cwd=d)
    ca.ext(os.path.join(d, f"{tag}.ext"), ("basicConstraints=critical,CA:TRUE\n" if plant == "cert-leaf-is-ca" else "basicConstraints=CA:FALSE\n")
           + "subjectAltName=" + ",".join(f"DNS:{n}" for n in names) + "\n")
    start = now - timedelta(days=rnd.randint(5, 60))
    end = start + timedelta(days=rnd.choice([90, 90, 365, 397]))
    if plant == "cert-expired":
        start, end = now - timedelta(days=200), now - timedelta(days=rnd.randint(1, 100))
    elif plant == "cert-expiring":
        start, end = now - timedelta(days=80), now + timedelta(days=rnd.randint(1, 25))
    elif plant == "cert-not-yet-valid":
        start, end = now + timedelta(days=rnd.randint(2, 30)), now + timedelta(days=120)
    elif plant == "cert-too-long":
        end = start + timedelta(days=rnd.choice([730, 825, 1095]))
    if end - now < timedelta(days=31) and plant not in ("cert-expired", "cert-expiring"):
        end = now + timedelta(days=60)
    signer = "root" if plant == "cert-untrusted-root" and False else "int"
    ca.sign(f"{tag}.csr", f"{tag}.pem", signer, f"{tag}.ext", start, end, md="sha1" if plant == "cert-weak-signature" else "sha256")
    leaf, inter = ca.pem(f"{tag}.pem"), ca.pem("int.pem")
    if plant == "cert-incomplete-chain":
        return leaf
    if plant == "cert-chain-order":
        return inter + leaf
    return leaf + inter


def good_headers(rnd, host, nonce):
    h = [("Content-Type", "text/html; charset=utf-8")]
    if rnd.random() < .5:
        h.append(("Server", rnd.choice(["nginx", "cloudflare", "AmazonS3", "Apache"])))
    h.append(("Strict-Transport-Security", f"max-age={rnd.choice([31536000, 63072000])}" + rnd.choice(["", "; includeSubDomains", "; includeSubDomains; preload"])))
    style = rnd.randrange(3)
    if style == 0:
        csp = f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; object-src 'none'; base-uri 'none'"
    elif style == 1:
        csp = f"script-src 'nonce-{nonce}' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'"
    else:
        csp = f"default-src 'self' https://cdn.{host}; img-src * data:; style-src 'self' 'unsafe-inline'"
    frame = rnd.randrange(3)
    if frame in (0, 2):
        csp += "; frame-ancestors " + rnd.choice(["'self'", "'none'"])
    h.append(("Content-Security-Policy", csp))
    if frame in (1, 2):
        h.append(("X-Frame-Options", rnd.choice(["DENY", "SAMEORIGIN"])))
    h.append(("X-Content-Type-Options", "nosniff"))
    if rnd.random() < .7:
        h.append(("Referrer-Policy", rnd.choice(["strict-origin-when-cross-origin", "no-referrer", "same-origin"])))
    if rnd.random() < .7:
        name = rnd.choice(["session", "sid", "__Host-session", "connect.sid", "PHPSESSID", "auth_token"])
        h.append(("Set-Cookie", f"{name}={rnd.randrange(16**20):x}; Path=/; Secure; HttpOnly; SameSite={rnd.choice(['Lax', 'Strict'])}"))
    if rnd.random() < .5:
        h.append(("Set-Cookie", f"theme={rnd.choice(['dark', 'light'])}; Path=/; Secure; SameSite=Lax; Max-Age=31536000"))
    if rnd.random() < .3:
        h.append(("Set-Cookie", "old_session=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"))
    if rnd.random() < .3:
        h += [("Access-Control-Allow-Origin", f"https://app.{host}"), ("Access-Control-Allow-Credentials", "true"), ("Vary", "Origin")]
    return h


def apply(plant, h, host):
    def drop(name):
        return [(k, v) for k, v in h if k.lower() != name]

    def edit(name, fn):
        return [(k, fn(v)) if k.lower() == name else (k, v) for k, v in h]

    def session_cookie(extra=""):
        hh = [(k, v) for k, v in h if not (k == "Set-Cookie" and v.split("=")[0] in ("session", "sid", "__Host-session", "connect.sid", "PHPSESSID", "auth_token"))]
        return hh + [("Set-Cookie", f"session=a1b2c3d4e5; Path=/{extra}")]

    if plant == "hsts-missing":
        return drop("strict-transport-security")
    if plant == "hsts-short":
        return edit("strict-transport-security", lambda v: "max-age=86400")
    if plant == "hsts-off":
        return edit("strict-transport-security", lambda v: "max-age=0")
    if plant == "csp-missing":
        h = drop("content-security-policy")
        return h if any(k == "X-Frame-Options" for k, _ in h) else h + [("X-Frame-Options", "SAMEORIGIN")]
    if plant == "csp-report-only":
        return [("Content-Security-Policy-Report-Only", v) if k == "Content-Security-Policy" else (k, v) for k, v in h] + [("X-Frame-Options", "DENY")]
    if plant == "csp-unsafe-inline":
        return edit("content-security-policy", lambda v: "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'self'")
    if plant == "csp-wide-scripts":
        return edit("content-security-policy", lambda v: "default-src 'self'; script-src 'self' https:; object-src 'none'; frame-ancestors 'self'")
    if plant == "csp-unsafe-eval":
        return edit("content-security-policy", lambda v: f"default-src 'self'; script-src 'self' 'unsafe-eval'; object-src 'none'; frame-ancestors 'self'")
    if plant == "clickjacking":
        h = drop("x-frame-options")
        return edit("content-security-policy", lambda v: "; ".join(p for p in v.split("; ") if not p.startswith("frame-ancestors")))
    if plant == "nosniff-missing":
        return drop("x-content-type-options")
    if plant == "version-leak":
        return drop("server") + [("Server", "Apache/2.4.29 (Ubuntu)"), ("X-Powered-By", "PHP/7.2.24")]
    if plant == "cookie-not-secure":
        return session_cookie("; HttpOnly; SameSite=Lax")
    if plant == "cookie-not-httponly":
        return session_cookie("; Secure; SameSite=Lax")
    if plant == "cookie-samesite-none":
        return h + [("Set-Cookie", "embed_pref=1; Path=/; SameSite=None")]
    if plant == "cookie-prefix":
        return h + [("Set-Cookie", f"__Host-csrf=zz9; Path=/; Secure; Domain={host}")]
    if plant == "cors-null":
        return drop("access-control-allow-origin") + [("Access-Control-Allow-Origin", "null"), ("Access-Control-Allow-Credentials", "true")]
    if plant == "cors-wildcard-credentials":
        return drop("access-control-allow-origin") + [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]
    if plant == "referrer-leaky":
        return drop("referrer-policy") + [("Referrer-Policy", "unsafe-url")]
    return h


def block(status, reason, headers, proto="HTTP/1.1"):
    return f"{proto} {status} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n"


def make_site(rnd, host, plants, nonce):
    h = good_headers(rnd, host, nonce)
    for p in plants:
        h = apply(p, h, host)
    redirect = [("Location", f"https://{host}/"), ("Content-Length", "0")]
    if "plain-http" in plants or "cookie-over-http" in plants:
        if "cookie-over-http" in plants:
            h = [(k, v) for k, v in h if k != "Set-Cookie"] + [("Set-Cookie", "PHPSESSID=9f8e7d6c; Path=/; HttpOnly")]
        h = [(k, v) for k, v in h if k != "Strict-Transport-Security"]
        return f"# url: http://{host}/\n" + block(200, "OK", h)
    text = f"# url: http://{host}/\n" + block(301, "Moved Permanently", redirect)
    if "https-to-http" in plants:
        text += block(302, "Found", [("Location", f"http://{host}/login")], "HTTP/2")
        text += block(200, "OK", [(k, v) for k, v in h if k != "Strict-Transport-Security"])
        return text
    return text + block(200, "OK", h, "HTTP/2")


def make_project(folder, seed=7, sites=None, rate=0.45):
    rnd = random.Random(seed)
    os.makedirs(folder, exist_ok=True)
    now = datetime.now(timezone.utc)
    truth = {"seed": seed, "sites": []}
    with tempfile.TemporaryDirectory() as tmp:
        ca = CA(tmp)
        other = None
        n = sites or rnd.randint(8, 14)
        for i in range(n):
            host = f"{rnd.choice(WORDS)}{i}.practice.test"
            plants = []
            if rnd.random() < rate:
                pool = HEADER_PLANTS + CERT_PLANTS
                plants = [rnd.choice(pool)]
                if rnd.random() < .3:
                    nxt = rnd.choice(pool)
                    if family(nxt) != family(plants[0]):
                        plants.append(nxt)
            if "cookie-over-http" in plants and "plain-http" not in plants:
                plants.append("plain-http")
            hp = [p for p in plants if not p.startswith("cert-")]
            cp = next((p for p in plants if p.startswith("cert-")), None)
            with open(os.path.join(folder, f"{host}.txt"), "w") as fh:
                fh.write(make_site(rnd, host, hp, f"{rnd.randrange(16**16):x}"))
            if cp == "cert-untrusted-root":
                if other is None:
                    other = CA(os.path.join(tmp, "other"), "Unknown Corp")
                pem = make_cert(other, host, "", rnd, now) + other.pem("root.pem")
            else:
                pem = make_cert(ca, host, cp or "", rnd, now)
            with open(os.path.join(folder, f"{host}.pem"), "w") as fh:
                fh.write(pem)
            want = set(plants)
            for p in plants:
                want |= ALSO.get(p, set())
            truth["sites"].append({"host": host, "planted": sorted(plants), "expect": sorted(want)})
        with open(os.path.join(folder, "practice-trust.pem"), "w") as fh:
            fh.write(ca.pem("root.pem"))
    with open(os.path.join(folder, "truth.json"), "w") as fh:
        json.dump(truth, fh, indent=1)
    return truth
