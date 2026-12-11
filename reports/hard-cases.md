| Case | Should warn? | Web-Guard said | Right? |
|---|---|---|---|
| Well-set site: strict headers and a valid chain | no | nothing | yes |
| Strict CSP that keeps 'unsafe-inline' only for old browsers (nonce + strict-dynamic) | no | nothing | yes |
| CORS that copies any Origin back, saved from the browser with Origin: https://evil.example | yes | high: cors-reflect | yes |
| Certificate the authority has revoked (key leaked) | yes | nothing | no |
| CSP allows a whole public CDN (cdnjs) that hosts old AngularJS, a known way around CSP | yes | nothing | no |
| Same copied-back CORS, saved with curl and no Origin header | yes | nothing | no |
| Session cookie set by JavaScript (document.cookie) without Secure | yes | nothing | no |
| CSP set in a <meta> tag instead of a header (works for scripts) | no | medium: csp-missing | no |
| Home page is fine but the saved file is the only page: /account has no headers at all | yes | nothing | no |
| Server still accepts TLS 1.0 and RC4 (good certificate, good headers) | yes | nothing | no |
