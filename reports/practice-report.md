# Web-Guard report

19 responses and 10 certificate files, trust store reports/practice-site/practice-trust.pem: **0 high**, 4 medium, 1 low.

| Severity | Finding | Where | Evidence | Fix |
|---|---|---|---|---|
| medium | Content-Security-Policy lets scripts load from almost anywhere | http://bank8.practice.test/ | script-src 'self' https: | List the exact script hosts, or use nonces with 'strict-dynamic'. |
| medium | Page is served over plain HTTP with no redirect to HTTPS | http://bank8.practice.test/ | 200 on http://bank8.practice.test/ | Redirect every http:// request to https:// and add HSTS. |
| medium | No Content-Security-Policy | https://news0.practice.test/ | Content-Security-Policy is not set | Add a policy that limits where scripts can load from (script-src with nonces or hashes, object-src 'none', base-uri 'none'). |
| medium | The certificate expires in 14 days | status4.practice.test | ends 2026-12-26 | Renew it, and set up automatic renewal (for example with ACME). |
| low | Content-Security-Policy allows eval() | https://clinic1.practice.test/ | script-src 'self' 'unsafe-eval' | Remove 'unsafe-eval' if the site's scripts do not need it. |
