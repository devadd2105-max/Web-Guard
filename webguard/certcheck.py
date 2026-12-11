"""Checks on a saved certificate chain (PEM or DER), with no network access: dates, host name,
signature and key strength, chain completeness against a trust store, and known-bad roots."""
import os
from datetime import datetime, timedelta, timezone

from .checks import Finding
from .der import read_certs

TRUST_FILES = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem", "/usr/lib/ssl/cert.pem"]
# Roots whose private keys were published, so anyone could sign for any site with them (all 2015).
COMPROMISED = {"Superfish, Inc.": "Superfish adware root shipped on Lenovo laptops",
               "eDellRoot": "root installed by Dell support software",
               "DSDTestProvider": "root installed by Dell System Detect"}
WEAK_SIG = ("md2-rsa", "md5-rsa", "sha1-rsa", "sha1-ecdsa", "sha1-dsa")


def load_trust(path=None):
    """Subjects of trusted roots: {subject tuple: cert}. Empty when no store is found."""
    for p in [path] if path else TRUST_FILES:
        if p and os.path.isfile(p):
            with open(p, "rb") as fh:
                certs, _ = read_certs(fh.read())
            return {tuple(c.subject): c for c in certs}, p
    return {}, ""


def host_matches(host, cert):
    host = host.lower().rstrip(".")
    if host in cert.ips:
        return True
    for name in cert.dns:
        n = name.lower().rstrip(".")
        if n == host:
            return True
        if n.startswith("*.") and "." in host:
            first, rest = host.split(".", 1)
            if rest == n[2:] and first and n[2:].count(".") >= 1:
                return True
    return False


def max_days(issued):
    if issued >= datetime(2020, 9, 1, tzinfo=timezone.utc):
        return 398
    if issued >= datetime(2018, 3, 1, tzinfo=timezone.utc):
        return 825
    if issued >= datetime(2015, 4, 1, tzinfo=timezone.utc):
        return 39 * 31
    return None


def order(certs):
    """Leaf first, then each issuer. Certificates that do not fit go at the end, in file order."""
    if not certs:
        return [], False
    subjects = {tuple(c.subject) for c in certs}
    issuers_of_others = {tuple(c.issuer) for c in certs if not c.self_issued}
    leaves = [c for c in certs if tuple(c.subject) not in issuers_of_others and not c.ca] or \
             [c for c in certs if tuple(c.subject) not in issuers_of_others] or certs[:1]
    chain = [leaves[0]]
    left = [c for c in certs if c is not leaves[0]]
    while True:
        cur = chain[-1]
        if cur.self_issued:
            break
        nxt = next((c for c in left if tuple(c.subject) == tuple(cur.issuer)), None)
        if not nxt:
            break
        chain.append(nxt)
        left.remove(nxt)
    in_order = [c.der for c in certs[:len(chain)]] == [c.der for c in chain]
    return chain + left, in_order and bool(subjects)


def check(path, host="", now=None, trust=None):
    """trust: (subjects dict, store path) from load_trust."""
    now = now or datetime.now(timezone.utc)
    store, store_path = trust if trust is not None else load_trust()
    with open(path, "rb") as fh:
        certs, problems = read_certs(fh.read())
    out = []
    if not certs:
        return [Finding("cert-unreadable", "medium", "No certificate could be read", path, "; ".join(problems) or "empty file",
                        "Save the certificate as PEM (openssl s_client -showcerts) and try again.")], None
    chain, in_order = order(certs)
    leaf = chain[0]
    label = host or leaf.cn() or (leaf.dns[0] if leaf.dns else path)

    def f(rule, sev, title, evidence, step, tech=""):
        out.append(Finding(rule, sev, title, label, evidence, step, tech))

    def when(d):
        return d.strftime("%Y-%m-%d")

    for i, c in enumerate(chain):
        who = "certificate" if i == 0 else f"chain certificate {c.cn() or c.name()}"
        anchor = i > 0 and c.self_issued and tuple(c.subject) in store
        if anchor:
            continue
        if now > c.not_after:
            f("cert-expired", "high", f"The {who} expired on {when(c.not_after)}", f"valid {when(c.not_before)} to {when(c.not_after)}",
              "Renew it now; browsers show a full-page warning.")
        elif now < c.not_before:
            f("cert-not-yet-valid", "high", f"The {who} is not valid until {when(c.not_before)}", f"valid from {when(c.not_before)}",
              "Check the server clock and the certificate's start date.")
        elif i == 0 and c.not_after - now <= timedelta(days=30):
            days = (c.not_after - now).days
            f("cert-expiring", "high" if days <= 7 else "medium", f"The certificate expires in {days} days", f"ends {when(c.not_after)}",
              "Renew it, and set up automatic renewal (for example with ACME).")
        if c.sig in WEAK_SIG and not (c.self_issued and i > 0):
            f("cert-weak-signature", "high", f"The {who} is signed with {c.sig.split('-')[0].upper()}", f"signature {c.sig}",
              "Reissue it with a SHA-256 signature; SHA-1 and MD5 signatures can be forged and browsers reject them.")
        if (c.key.startswith("RSA") and 0 < c.bits < 2048) or (c.key == "EC" and 0 < c.bits < 256) or c.key == "DSA":
            f("cert-weak-key", "high", f"The {who} uses a weak {c.key} {c.bits}-bit key", f"{c.key} {c.bits} bits",
              "Reissue it with RSA 2048+ or an EC P-256 key.")
    for c in chain:
        for nm in (c.cn("issuer"), c.cn()):
            if nm in COMPROMISED:
                f("cert-compromised-root", "high", f"Chain uses the {nm} root, whose private key is public",
                  f"{nm}: {COMPROMISED[nm]}", "Remove that root from every machine's trust store and treat traffic through it as intercepted.", "T1553.004")
                break
    if host:
        if not leaf.dns and not leaf.ips:
            f("cert-no-san", "high", "Certificate has no Subject Alternative Name, so browsers reject it", f"CN={leaf.cn()} only",
              "Reissue it with the host names in the SAN extension.")
        elif not host_matches(host, leaf):
            names = ", ".join(leaf.dns[:5]) + (f" and {len(leaf.dns) - 5} more" if len(leaf.dns) > 5 else "")
            f("cert-wrong-host", "high", f"Certificate is not for {host}", f"covers {names or ', '.join(leaf.ips)}",
              "Install the right certificate or add this name to it.")
    limit = max_days(leaf.not_before)
    if limit and (leaf.not_after - leaf.not_before).days > limit and not leaf.self_issued:
        f("cert-too-long", "medium", f"Certificate is valid for {(leaf.not_after - leaf.not_before).days} days, longer than browsers accept",
          f"issued {when(leaf.not_before)}, limit then {limit} days", "Reissue it with a shorter life (public CAs now issue 398 days or less).")
    if leaf.ca and len(chain) > 0 and not leaf.self_issued:
        f("cert-leaf-is-ca", "medium", "The site's certificate is marked as a certificate authority", "basicConstraints CA:TRUE",
          "Reissue it as an end-entity certificate (CA:FALSE).")
    known = any(c.cn("issuer") in COMPROMISED or c.cn() in COMPROMISED for c in chain)
    linked = 1
    while linked < len(chain) and tuple(chain[linked].subject) == tuple(chain[linked - 1].issuer):
        linked += 1
    trusted = any(tuple(c.issuer) in store or (c.self_issued and tuple(c.subject) in store) for c in chain[:linked])
    last = chain[linked - 1]
    if leaf.self_issued and tuple(leaf.subject) not in store:
        f("cert-self-signed", "high", "The certificate is self-signed, so no browser trusts it", f"issuer = subject = {leaf.name()[:120]}",
          "Use a certificate from a public CA (free from Let's Encrypt) or your organisation's CA.")
    elif store and not known and not trusted:
        if last.self_issued:
            f("cert-untrusted-root", "high", f"Chain ends at a root that is not trusted: {last.cn() or last.name()}", f"not in {store_path}",
              "Use a public CA; if this is your organisation's own CA, pass its root with --trust.")
        elif linked == 1:
            f("cert-incomplete-chain", "medium", "The server's chain is missing its intermediate certificate",
              f"issuer {leaf.cn('issuer') or leaf.name('issuer')} is neither in the file nor in {store_path}",
              "Serve the full chain (leaf plus intermediates); some clients cannot fill the gap themselves.")
        else:
            f("cert-unknown-root", "medium", f"Chain leads to a root this trust store does not have: {last.cn('issuer') or last.name('issuer')}",
              f"not in {store_path}", "If the root was removed from browsers, move to a CA they still trust; if it is your own CA, pass it with --trust.")
    if not in_order and len(certs) > 1:
        f("cert-chain-order", "low", "Certificates in the chain are out of order", "the file does not go leaf, then each issuer",
          "Put the leaf first, then each issuer in turn.")
    if problems:
        f("cert-unreadable", "low", "Part of the file could not be read", "; ".join(problems), "Check the file.")
    return out, leaf
