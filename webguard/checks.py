"""Checks on headers and cookies. Each finding: rule, severity, title, url, evidence, next step."""
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass
class Finding:
    rule: str
    severity: str        # high | medium | low
    title: str
    target: str          # the URL, host or file it is about
    evidence: str
    next_step: str
    technique: str = ""


SESSIONISH = re.compile(r"(^|[_.-])(sess(ion)?|sid|auth|token|jwt|login|remember|connect\.sid|phpsessid|jsessionid|asp\.net_sessionid|"
                        r"laravel_session|_session|access|refresh|identity)($|[_.-])|^(phpsessid|jsessionid|sid|sessionid)$", re.I)
VERSION = re.compile(r"\d+\.\d+")
HSTS_MIN = 15552000          # 180 days


def csp_parse(value):
    out = {}
    for part in value.split(";"):
        bits = part.strip().split()
        if bits and bits[0].lower() not in out:
            out[bits[0].lower()] = [b for b in bits[1:]]
    return out


def _script_sources(csp):
    for d in ("script-src-elem", "script-src", "default-src"):
        if d in csp:
            return d, csp[d]
    return None, None


def header_checks(r):
    """Checks for one page response (status 200-299 and 300-399 are both looked at; errors only for leaks)."""
    out = []

    def f(rule, sev, title, evidence, step, tech=""):
        out.append(Finding(rule, sev, title, r.url, evidence, step, tech))

    loc = r.first("location")
    if 300 <= r.status < 400 and loc:
        if r.https and loc.lower().startswith("http://"):
            f("https-to-http", "high", "An HTTPS page redirects to plain HTTP", f"Location: {loc}",
              "Redirect to the https:// address instead, so traffic is never sent unencrypted.", "T1557")
        elif not r.https and not loc.lower().startswith("https://") and not loc.startswith("/"):
            pass
    if not r.https:
        if 200 <= r.status < 300 and r.document:
            f("plain-http", "medium", "Page is served over plain HTTP with no redirect to HTTPS", f"{r.status} on {r.url}",
              "Redirect every http:// request to https:// and add HSTS.", "T1557")
        elif 300 <= r.status < 400 and loc and loc.lower().startswith("http://") and urlsplit(loc).hostname == r.host:
            f("plain-http", "medium", "Plain-HTTP page redirects to another plain-HTTP page", f"Location: {loc}",
              "Redirect http:// straight to https://.", "T1557")
    leak = []
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-runtime-version"):
        for v in r.get(name):
            if name != "server" or VERSION.search(v):
                leak.append(f"{name}: {v}")
    if leak:
        f("version-leak", "low", "Headers give away software versions", "; ".join(leak),
          "Turn off version banners (e.g. ServerTokens Prod, expose_php Off, removeServerHeader) so scanners cannot match known flaws.")
    if not (200 <= r.status < 300) or not r.document:
        return out

    if r.https:
        hsts = r.first("strict-transport-security")
        if hsts is None:
            f("hsts-missing", "medium", "No HSTS header on an HTTPS page", "Strict-Transport-Security is not set",
              "Add Strict-Transport-Security: max-age=31536000; includeSubDomains, so browsers never fall back to HTTP.", "T1557")
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            if not m:
                f("hsts-invalid", "medium", "HSTS header cannot be read by browsers", f"Strict-Transport-Security: {hsts}",
                  "Use the form max-age=31536000; includeSubDomains.", "T1557")
            elif int(m.group(1)) == 0:
                f("hsts-off", "medium", "HSTS is switched off (max-age=0)", f"Strict-Transport-Security: {hsts}",
                  "Set max-age to at least a year unless HTTPS is really being removed.", "T1557")
            elif int(m.group(1)) < HSTS_MIN:
                f("hsts-short", "low", "HSTS lasts less than six months", f"Strict-Transport-Security: {hsts}",
                  "Raise max-age to 31536000 (one year).")

    csp_raw = r.get("content-security-policy")
    csp = csp_parse(",".join(csp_raw)) if csp_raw else None
    if csp is None:
        if r.first("content-security-policy-report-only"):
            f("csp-report-only", "medium", "Content-Security-Policy only reports, it does not block", "only Content-Security-Policy-Report-Only is set",
              "Once the reports are clean, send the same policy as Content-Security-Policy.")
        else:
            f("csp-missing", "medium", "No Content-Security-Policy", "Content-Security-Policy is not set",
              "Add a policy that limits where scripts can load from (script-src with nonces or hashes, object-src 'none', base-uri 'none').")
    else:
        d, src = _script_sources(csp)
        low = [s.lower() for s in src or []]
        strong = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in low)
        if d is None:
            f("csp-no-script-limit", "medium", "Content-Security-Policy does not limit scripts", f"no script-src or default-src in: {'; '.join(csp_raw)[:160]}",
              "Add script-src (or default-src) so injected scripts cannot run.")
        else:
            if "'unsafe-inline'" in low and not strong and "'strict-dynamic'" not in low:
                f("csp-unsafe-inline", "medium", "Content-Security-Policy allows inline scripts", f"{d} {' '.join(src)}",
                  "Replace 'unsafe-inline' with nonces or hashes; otherwise the policy does not stop cross-site scripting.")
            wide = [s for s in low if s in ("*", "http:", "https:", "data:", "blob:") or s.startswith("http://")]
            if wide and "'strict-dynamic'" not in low:
                f("csp-wide-scripts", "medium", "Content-Security-Policy lets scripts load from almost anywhere", f"{d} {' '.join(src)}",
                  "List the exact script hosts, or use nonces with 'strict-dynamic'.")
            if "'unsafe-eval'" in low:
                f("csp-unsafe-eval", "low", "Content-Security-Policy allows eval()", f"{d} {' '.join(src)}",
                  "Remove 'unsafe-eval' if the site's scripts do not need it.")
        if "object-src" not in csp and "default-src" not in csp:
            f("csp-object-src", "low", "Content-Security-Policy leaves plugins open", "no object-src or default-src", "Add object-src 'none'.")

    xfo = (r.first("x-frame-options") or "").strip().upper()
    fa = csp.get("frame-ancestors") if csp else None
    if fa is None and xfo not in ("DENY", "SAMEORIGIN"):
        what = f"X-Frame-Options: {xfo}" if xfo else "neither X-Frame-Options nor CSP frame-ancestors is set"
        f("clickjacking", "medium", "Other sites can put this page in a frame (clickjacking)", what,
          "Add Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for old browsers).")
    elif fa is not None and any(s in ("*", "https:", "http:") for s in fa):
        f("clickjacking", "medium", "frame-ancestors lets any site frame this page", "frame-ancestors " + " ".join(fa),
          "Use frame-ancestors 'self' or name the sites that may frame it.")

    if (r.first("x-content-type-options") or "").strip().lower() != "nosniff":
        f("nosniff-missing", "low", "No X-Content-Type-Options: nosniff", "X-Content-Type-Options is not nosniff",
          "Add X-Content-Type-Options: nosniff so browsers do not guess file types.")
    rp = (r.first("referrer-policy") or "").strip().lower()
    if rp in ("unsafe-url", "no-referrer-when-downgrade"):
        f("referrer-leaky", "low", "Referrer-Policy sends full addresses to other sites", f"Referrer-Policy: {rp}",
          "Use strict-origin-when-cross-origin or no-referrer.")

    return out


def _same_site(a, b):
    a2, b2 = a.lower().split("."), b.lower().split(".")
    return a2[-2:] == b2[-2:]


def parse_cookie(value):
    parts = [p.strip() for p in value.split(";")]
    name, _, val = parts[0].partition("=")
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name.strip(), val, attrs


def cookie_checks(r):
    out = []
    for raw in r.get("set-cookie"):
        name, val, a = parse_cookie(raw)
        if not name:
            continue
        expired = False
        ma = a.get("max-age", "")
        if re.fullmatch(r"-?\d+", ma) and int(ma) <= 0:
            expired = True
        if "expires" in a and re.search(r"19[0-9]{2}|1970", a["expires"]):
            expired = True
        if expired or val in ("", "deleted"):
            continue                                       # a cookie being removed
        session = bool(SESSIONISH.search(name))
        tgt = f"{r.url} cookie {name}"
        secure, httponly = "secure" in a, "httponly" in a
        same = a.get("samesite", "").lower()

        def f(rule, sev, title, step, tech=""):
            out.append(Finding(rule, sev, title, tgt, f"Set-Cookie: {name}=…; " + "; ".join(p for p in raw.split(";")[1:]).strip()[:160], step, tech))

        if not r.https and session and not secure:
            f("cookie-over-http", "high", f"Session cookie {name} is set over plain HTTP",
              "Serve the site only over HTTPS; anyone on the network can copy this cookie and take over the session.", "T1539")
        elif r.https and not secure:
            f("cookie-not-secure", "medium" if session else "low", f"Cookie {name} lacks Secure",
              "Add Secure so the cookie is never sent over plain HTTP.", "T1539" if session else "")
        if session and not httponly:
            f("cookie-not-httponly", "medium", f"Session cookie {name} can be read by page scripts (no HttpOnly)",
              "Add HttpOnly, so an injected script cannot steal the session.", "T1539")
        if same == "none" and not secure:
            f("cookie-samesite-none", "medium", f"Cookie {name} has SameSite=None without Secure",
              "Browsers reject this pair; add Secure, or use SameSite=Lax.")
        elif session and not same:
            f("cookie-samesite-missing", "low", f"Session cookie {name} has no SameSite",
              "Add SameSite=Lax (or Strict) to help against cross-site request forgery.")
        if name.startswith("__Host-") and (not secure or "domain" in a or a.get("path", "") != "/"):
            f("cookie-prefix", "medium", f"Cookie {name} breaks the __Host- rules, so browsers drop it",
              "__Host- cookies need Secure, Path=/ and no Domain.")
        elif name.startswith("__Secure-") and not secure:
            f("cookie-prefix", "medium", f"Cookie {name} breaks the __Secure- rule, so browsers drop it", "__Secure- cookies need Secure.")
    return out


def cors_checks(r):
    """CORS settings matter on any successful response, pages and API answers alike."""
    out = []
    if not (200 <= r.status < 300):
        return out

    def f(rule, sev, title, evidence, step, tech=""):
        out.append(Finding(rule, sev, title, r.url, evidence, step, tech))

    acao = (r.first("access-control-allow-origin") or "").strip()
    cred = (r.first("access-control-allow-credentials") or "").strip().lower() == "true"
    if acao == "*" and cred:
        f("cors-wildcard-credentials", "medium", "CORS allows any site and also credentials", "Access-Control-Allow-Origin: * with Allow-Credentials: true",
          "Name the allowed origins; browsers block this pair, which usually means the code will be 'fixed' by reflecting any origin.")
    elif acao.lower() == "null" and cred:
        f("cors-null", "high", "CORS trusts the 'null' origin with credentials", "Access-Control-Allow-Origin: null, Allow-Credentials: true",
          "Remove null; sandboxed frames and local files send it, so any site can read responses as the user.", "T1539")
    elif r.origin and acao == r.origin and cred and urlsplit(r.origin).hostname and not _same_site(urlsplit(r.origin).hostname, r.host):
        f("cors-reflect", "high", "CORS echoes another site's origin and allows credentials", f"Origin {r.origin} was allowed with credentials",
          "Check the Origin against a fixed list; echoing it lets any site read this page as the logged-in user.", "T1539")
    return out


def run(responses):
    out, seen = [], set()
    for r in responses:
        for fd in header_checks(r) + cors_checks(r) + cookie_checks(r):
            key = (fd.rule, fd.target, fd.evidence)
            if key not in seen:
                seen.add(key)
                out.append(fd)
    return out
