"""Score the certificate checks on badssl.com's published test chains
(github.com/chromium/badssl.com, certs/sets/prod/pregen/chain). Each chain is checked as of
30 days after it was issued (30 days after it ended, for the expired one), against a trust
store of that time, so certificates that have simply aged since are not counted as findings.
'Should warn' follows badssl.com's own grouping of its test sites."""
import glob
import os
from datetime import timedelta

from . import certcheck
from .der import read_certs

SHOULD_WARN = {"wildcard-expired": "cert-expired", "wildcard-self-signed": "cert-self-signed", "fallback": "cert-wrong-host",
               "wildcard-incomplete-chain": "cert-incomplete-chain", "old_wildcard-incomplete-chain": "cert-incomplete-chain",
               "wildcard-sha1-2016": "cert-weak-signature", "wildcard-sha1-2017": "cert-weak-signature",
               "wildcard-sha1-intermediate": "cert-weak-signature", "subdomain-superfish": "cert-compromised-root",
               "subdomain-edellroot": "cert-compromised-root", "subdomain-dsdtestprovider": "cert-compromised-root",
               "subdomain-revoked": "revoked (needs a live CRL or OCSP check)",
               "subdomain-no-sct": "no Certificate Transparency proof", "subdomain-invalid-expected-sct": "no valid Certificate Transparency proof"}
HOSTS = {"fallback": "badssl.com", "old_wildcard-main-old": "badssl.com", "subdomain-captive-portal": "login.captive-portal.badssl.com"}


def host(base):
    if base in HOSTS:
        return HOSTS[base]
    name = base.replace("old_", "").split("-", 1)[-1]
    return f"{name}.badssl.com"


def run(folder, trust_path=None):
    trust = certcheck.load_trust(trust_path)
    rows, bad_ok, bad_n, good_ok, good_n = [], 0, 0, 0, 0
    for f in sorted(glob.glob(os.path.join(folder, "*.pem"))):
        base = os.path.basename(f)[:-4]
        with open(f, "rb") as fh:
            certs, _ = read_certs(fh.read())
        if not certs:
            continue
        leaf = certcheck.order(certs)[0][0]
        now = leaf.not_after + timedelta(days=30) if "expired" in base else leaf.not_before + timedelta(days=30)
        fs, _ = certcheck.check(f, host=host(base), now=now, trust=trust)
        serious = sorted({x.rule for x in fs if x.severity in ("high", "medium")})
        want = SHOULD_WARN.get(base)
        if want:
            bad_n += 1
            ok = want in serious
            bad_ok += ok
        else:
            good_n += 1
            ok = not serious
            good_ok += ok
        rows.append({"sample": base, "should_warn": want or "", "said": serious, "right": ok})
    return {"trust_store": trust[1], "bad_caught": f"{bad_ok}/{bad_n}", "good_left_quiet": f"{good_ok}/{good_n}", "rows": rows}
