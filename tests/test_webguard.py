import io
import json
import os
import random
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from webguard import alerts, certcheck, checks, report, responses, scan, simulate  # noqa: E402
from webguard.__main__ import main  # noqa: E402
from webguard.der import read_certs  # noqa: E402

GOOD = [("Strict-Transport-Security", "max-age=63072000"), ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")]


def raw(headers, url="https://a.example.org/", status="200 OK"):
    return f"# url: {url}\nHTTP/2 {status}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n"


def rules_for(headers, url="https://a.example.org/"):
    return {f.rule for f in checks.run(responses.from_raw(raw(headers, url), url))}


class Headers(unittest.TestCase):
    def test_good_page_is_quiet(self):
        self.assertEqual(set(), {r for r in rules_for(GOOD)})

    def test_missing_hsts_and_csp(self):
        got = rules_for([("X-Content-Type-Options", "nosniff")])
        self.assertIn("hsts-missing", got)
        self.assertIn("csp-missing", got)
        self.assertIn("clickjacking", got)

    def test_nonce_keeps_unsafe_inline_quiet(self):
        h = GOOD[:2] + [("Content-Security-Policy", "script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https:; object-src 'none'; frame-ancestors 'self'")]
        self.assertFalse({"csp-unsafe-inline", "csp-wide-scripts"} & rules_for(h))

    def test_unsafe_inline_without_nonce(self):
        h = GOOD[:2] + [("Content-Security-Policy", "script-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'self'")]
        self.assertIn("csp-unsafe-inline", rules_for(h))

    def test_cookies(self):
        got = rules_for(GOOD + [("Set-Cookie", "session=1; Path=/"), ("Set-Cookie", "__Host-x=1; Path=/; Secure; Domain=a.example.org")])
        self.assertTrue({"cookie-not-secure", "cookie-not-httponly", "cookie-prefix"} <= got)

    def test_deleted_cookie_is_skipped(self):
        got = rules_for(GOOD + [("Set-Cookie", "session=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")])
        self.assertFalse(any(r.startswith("cookie-") for r in got))

    def test_cors(self):
        self.assertIn("cors-null", rules_for(GOOD + [("Access-Control-Allow-Origin", "null"), ("Access-Control-Allow-Credentials", "true")]))
        self.assertIn("cors-wildcard-credentials", rules_for(GOOD + [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]))

    def test_redirect_chain_to_http(self):
        text = "# url: http://a.example.org/\nHTTP/1.1 301 Moved\r\nLocation: https://a.example.org/\r\n\r\n" \
               "HTTP/2 302 Found\r\nLocation: http://a.example.org/login\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"
        got = {f.rule for f in checks.run(responses.from_raw(text, ""))}
        self.assertIn("https-to-http", got)

    def test_har_reflect(self):
        har = {"log": {"entries": [{"request": {"url": "https://api.example.org/", "headers": [{"name": "Origin", "value": "https://evil.example"}]},
                                    "response": {"status": 200, "headers": [{"name": "Access-Control-Allow-Origin", "value": "https://evil.example"},
                                                                            {"name": "Access-Control-Allow-Credentials", "value": "true"}]}}]}}
        got = {f.rule for f in checks.run(responses.from_har(har))}
        self.assertIn("cors-reflect", got)


class Certificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ca = simulate.CA(os.path.join(cls.tmp.name, "ca"))
        cls.trust = os.path.join(cls.tmp.name, "trust.pem")
        with open(cls.trust, "w") as fh:
            fh.write(cls.ca.pem("root.pem"))
        cls.now = datetime.now(timezone.utc)

    def check(self, plant, host="www.shop.test"):
        pem = simulate.make_cert(self.ca, host, plant, random.Random(3), self.now)
        path = os.path.join(self.tmp.name, f"{plant}.pem")
        with open(path, "w") as fh:
            fh.write(pem)
        fs, _ = certcheck.check(path, host=host, now=self.now, trust=certcheck.load_trust(self.trust))
        return {f.rule for f in fs}

    def test_good_chain_quiet(self):
        self.assertEqual(set(), self.check(None))

    def test_each_problem(self):
        for plant in ("cert-expired", "cert-not-yet-valid", "cert-wrong-host", "cert-self-signed", "cert-weak-key",
                      "cert-incomplete-chain", "cert-chain-order", "cert-leaf-is-ca", "cert-too-long", "cert-weak-signature"):
            with self.subTest(plant=plant):
                self.assertIn(plant, self.check(plant))

    def test_parse_der_and_pem_alike(self):
        pem = self.ca.pem("root.pem").encode()
        certs, _ = read_certs(pem)
        import base64
        body = b"".join(l for l in pem.splitlines() if not l.startswith(b"-----"))
        certs2, _ = read_certs(base64.b64decode(body))
        self.assertEqual(certs[0].sha256, certs2[0].sha256)
        self.assertTrue(certs[0].ca)

    def test_wildcard_one_label(self):
        c = read_certs(simulate.make_cert(self.ca, "a.shop.test", None, random.Random(1), self.now).encode())[0][0]
        if any(n.startswith("*.") for n in c.dns):
            self.assertTrue(certcheck.host_matches("x.shop.test", c))
            self.assertFalse(certcheck.host_matches("y.x.shop.test", c))

    def test_max_days(self):
        self.assertEqual(398, certcheck.max_days(datetime(2021, 1, 1, tzinfo=timezone.utc)))
        self.assertEqual(825, certcheck.max_days(datetime(2019, 1, 1, tzinfo=timezone.utc)))


class EndToEnd(unittest.TestCase):
    def test_practice_project_and_cli(self):
        with tempfile.TemporaryDirectory() as d:
            truth = simulate.make_project(d, 3, sites=4)
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["check", d, "--trust", os.path.join(d, "practice-trust.pem"), "--format", "alerts", "--fail-on", "none"])
            self.assertEqual(0, code)
            lines = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
            self.assertTrue(all(l["schema"] == alerts.SCHEMA and l["layer"] == "web" for l in lines))
            if any(s["planted"] for s in truth["sites"]):
                self.assertTrue(lines)
            for fmt in ("text", "md", "json", "html"):
                with redirect_stdout(io.StringIO()):
                    main(["check", d, "--trust", os.path.join(d, "practice-trust.pem"), "--format", fmt, "--fail-on", "none"])

    def test_junk_does_not_crash(self):
        rnd = random.Random(9)
        with tempfile.TemporaryDirectory() as d:
            for i in range(40):
                blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 800)))
                with open(os.path.join(d, f"junk{i}" + rnd.choice([".pem", ".der", ".txt", ".har", ".json"])), "wb") as fh:
                    fh.write(blob)
            scan.run([d])


if __name__ == "__main__":
    unittest.main()
