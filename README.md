<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Web-Guard: what the browser is told" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Web-Guard/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Web-Guard/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Web-Guard

Checks a website's security settings from saved responses and certificates: the headers that protect a page in the browser (HTTPS redirects, HSTS, Content-Security-Policy, framing, cookies, CORS) and the TLS certificate chain (dates, host names, signature and key strength, trust, known bad roots). It is the **web layer** of a defence-in-depth set of tools, and it writes the shared `defence-alert/1` format so a hub can join its alerts with the other layers.

Python 3.10+ with no other packages. It never goes online: you save what to check (with `curl`, `openssl` or the browser's network tab) and Web-Guard reads the files. Its certificate reader is its own small DER parser, checked against `openssl x509` on 180 certificates (all 180 agree on names, dates, key size, signature and CA flag).

## What it checks

| Area | Checks | Severity |
|---|---|---|
| Transport | Page served over plain HTTP; an HTTPS page that redirects back to HTTP (ATT&CK T1557) | medium; high |
| HSTS | Missing, switched off (`max-age=0`), unreadable, or shorter than 180 days | medium; low for short |
| Content-Security-Policy | Missing, report-only, no script limit, `'unsafe-inline'` without a nonce, hash or `'strict-dynamic'`, scripts allowed from `*`, `https:` or `data:`; `'unsafe-eval'` and no `object-src` | medium; low |
| Framing | Neither `X-Frame-Options` nor `frame-ancestors`, or `frame-ancestors *` (clickjacking) | medium |
| Other headers | No `nosniff`, a leaky `Referrer-Policy`, server or framework version numbers | low |
| Cookies | Session-like cookie without `Secure` or `HttpOnly`, a cookie set over plain HTTP, `SameSite=None`, broken `__Host-`/`__Secure-` rules | high to low |
| CORS | `*` with credentials, the `null` origin with credentials, another site's origin copied back with credentials (when the request's Origin was saved, as in a HAR file) | medium; high |
| Certificate | Expired, not yet valid, expiring within 30 days, wrong host, no SAN, self-signed, untrusted or unknown root, missing intermediate, SHA-1 or MD5 signature, RSA under 2048 or EC under 256 bits, longer than the CA/Browser Forum limit, leaf marked as a CA, chain out of order | high to low |
| Known bad roots | Superfish, eDellRoot and DSDTestProvider, roots that adware and laptop makers installed with their private keys inside (ATT&CK T1553.004) | high |

## Run it

```bash
# save what to check (on your own computer)
curl -sSIL http://example.org/ > example.org.txt        # every response in the redirect chain
openssl s_client -connect example.org:443 -servername example.org -showcerts </dev/null > example.org.pem
# or: browser DevTools > Network > "Save all as HAR"  ->  example.org.har

python3 -m webguard check example.org.txt example.org.pem      # exit code 1 if anything high is found
python3 -m webguard check saved/ --format html > report.html   # or md, json, alerts
python3 -m webguard check site.har --fail-on medium            # stricter gate for a CI pipeline
python3 -m webguard check old.pem --now 2027-03-01             # "will this still be fine in March?"
python3 -m webguard simulate practice --seed 7                 # practice sites with planted weaknesses
python3 -m webguard evaluate heldout
python3 -m webguard badssl path/to/badssl/chains --trust roots-2020.pem
python3 -m webguard hard
```

A raw header file can start with a `# url: ...` line saying where it came from; otherwise pass `--url`. The host a certificate must cover is taken from the file name (`example.org.pem`) or `--host`. Trust comes from the system store unless `--trust` names a PEM file of roots.

## Results

**Practice sites.** `simulate` builds small websites with the local `openssl`: a practice root and intermediate, leaf certificates (EC and RSA, single names and wildcards), and a redirect chain of headers in three different healthy CSP styles. About 45% of sites get one or two of 33 planted weaknesses (21 in headers, 12 in certificates). Seeds 1 to 10 were used while building; seeds 101 to 160 were run once at the end.

| | Dev (seeds 1–10) | Held out (seeds 101–160) |
|---|---|---|
| Planted weaknesses found | 63 / 63 | 388 / 390 |
| Healthy sites given a medium or high warning | 0 / 63 | 0 / 354 |
| Unexpected medium or high warnings on planted sites | 0 | 0 |

The two held-out misses are mistakes in the practice builder, not in the checker: both sites were plain-HTTP-only, and the step that makes a site plain HTTP also removed the planted weakness (the HSTS header in one, the cookie without `HttpOnly` in the other). Web-Guard reported the plain HTTP on both. The score is kept as it was run.

**badssl.com test certificates.** Google's [badssl.com](https://github.com/chromium/badssl.com) publishes the certificate chains behind its test sites (`certs/sets/prod/pregen/chain`, Apache 2.0). Each chain was checked as of 30 days after it was issued (30 days after it ended, for the expired one), against Mozilla's root list from June 2020 (certifi 2020.6.20), so certificates that have simply aged since are not counted.

| | Result |
|---|---|
| Bad certificates caught | 11 / 14: expired, self-signed, two missing-intermediate chains, three SHA-1 chains, wrong host, and all three known-bad roots (Superfish, eDellRoot, DSDTestProvider) |
| Bad certificates missed | revoked, no Certificate Transparency proof, invalid Certificate Transparency proof: all three need live information that a saved file does not hold |
| Good certificates left quiet | 19 / 19, including 1,000 and 10,000 SAN names, RSA 8192 and EC 384 |

With today's root store instead, all 19 good chains are flagged as leading to an unknown root, because the DigiCert root they chain to has since been removed from the store. That is the right answer for today, and the reason the store is something you choose with `--trust`.

**Damaged files.** 1,700 certificates (PEM and DER), header dumps and HAR files with random bytes changed, cut or added: 0 crashes; files that cannot be read are named as problems.

**Hard cases**, built to show where it stops working (`python3 -m webguard hard`): 3 of 10 right.

| Case | Should warn? | Web-Guard said | Right? |
|---|---|---|---|
| Well-set site: strict headers and a valid chain | no | nothing | yes |
| Strict CSP that keeps `'unsafe-inline'` only for old browsers (nonce + `'strict-dynamic'`) | no | nothing | yes |
| CORS that copies any Origin back, saved from the browser with the Origin header | yes | high: cors-reflect | yes |
| Certificate the authority has revoked | yes | nothing | no |
| CSP allows a whole public CDN (cdnjs) that hosts old AngularJS, a known way around CSP | yes | nothing | no |
| Same copied-back CORS, saved with curl and no Origin header | yes | nothing | no |
| Session cookie set by JavaScript (`document.cookie`) without Secure | yes | nothing | no |
| CSP set in a `<meta>` tag instead of a header | no | medium: csp-missing | no |
| Home page is fine, but `/account` (not saved) has no headers at all | yes | nothing | no |
| Server still accepts TLS 1.0 and RC4 | yes | nothing | no |

## Limits

- **Only what you saved.** It checks the pages and certificates in the files. Other pages of the same site can be set up differently, and anything JavaScript does in the browser (cookies set by scripts, `<meta>` policies) is not read.
- **No revocation or Certificate Transparency.** Revoked certificates and missing CT proofs need live CRL, OCSP or CT log lookups.
- **No signature check.** It follows the chain by names and checks what the certificates say, but it does not verify the cryptographic signatures, so a forged chain with the right names would pass. `openssl verify` does that part.
- **No TLS protocol or cipher check.** Old protocol versions and weak ciphers need a live handshake test, such as `testssl.sh` or `sslyze`.
- **CSP is judged by its sources, not by what those sources host.** Allowing a public CDN looks fine to it, even when that CDN has script gadgets that get around the policy.
- **CORS echo needs the request's Origin.** HAR files from the browser have it; a plain `curl` dump does not, so pass `-H "Origin: https://evil.example"` to curl to test for it.
- While this was built, the build machine could not reach websites directly, so the results use practice sites and badssl.com's published files rather than live sites.

## Output for the hub

`--format alerts` writes one `defence-alert/1` JSON line per finding, with layer `web`, the URL or host as the entity, the header or certificate detail as evidence and the fix as the next step. ATT&CK techniques are added where they fit (T1557 for downgrades to HTTP, T1539 for cookie and CORS problems that expose sessions, T1553.004 for known bad roots). A sample is in [reports/practice-alerts.jsonl](reports/practice-alerts.jsonl).

## Safety

Web-Guard reads files only. It does not connect to websites, send requests or test logins. The practice sites are text files and certificates for made-up `.practice.test` names, signed by a throwaway authority whose keys are deleted when the build ends. It is for checking sites you own or are allowed to review.
