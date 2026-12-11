"""Read saved web responses: raw header dumps (curl -sSIL, curl -D, a browser's 'copy response
headers'), HAR files from a browser's network tab, or JSON lines {"url", "status", "headers"}."""
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit


@dataclass
class Response:
    url: str
    status: int
    headers: list = field(default_factory=list)      # [(lower-case name, value)], in order
    source: str = ""
    origin: str = ""                                 # the request's Origin header, when known
    document: bool = True                            # a page, not an image or script

    def get(self, name):
        vals = [v for k, v in self.headers if k == name]
        return vals

    def first(self, name):
        v = self.get(name)
        return v[0] if v else None

    @property
    def https(self):
        return urlsplit(self.url).scheme == "https"

    @property
    def host(self):
        return (urlsplit(self.url).hostname or "").lower()


_STATUS = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})")


def from_raw(text, url, source=""):
    """One or more header blocks, as curl prints them when it follows redirects."""
    out, cur = [], None
    here = url
    for line in text.replace("\r\n", "\n").split("\n"):
        m = _STATUS.match(line)
        if m:
            if cur:
                loc = cur.first("location")
                here = urljoin(cur.url, loc) if loc and 300 <= cur.status < 400 else cur.url
            cur = Response(here, int(m.group(1)), source=source)
            out.append(cur)
            continue
        if cur is None or not line.strip() or ":" not in line or line[0] in " \t":
            continue
        k, v = line.split(":", 1)
        if re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", k.strip()):
            cur.headers.append((k.strip().lower(), v.strip()))
    return out


def from_har(data, source=""):
    out = []
    for e in (data.get("log") or {}).get("entries") or []:
        if not isinstance(e, dict):
            continue
        req, res = e.get("request") or {}, e.get("response") or {}
        if not isinstance(req, dict) or not isinstance(res, dict) or not req.get("url"):
            continue
        hdr = [(str(h.get("name", "")).lower(), str(h.get("value", ""))) for h in res.get("headers") or [] if isinstance(h, dict)]
        origin = next((str(h.get("value", "")) for h in req.get("headers") or [] if isinstance(h, dict) and str(h.get("name", "")).lower() == "origin"), "")
        mime = str((res.get("content") or {}).get("mimeType") or dict(hdr).get("content-type", ""))
        kind = str(e.get("_resourceType") or "")
        doc = kind == "document" or (not kind and ("html" in mime or 300 <= int(res.get("status") or 0) < 400))
        try:
            status = int(res.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        out.append(Response(str(req["url"]), status, hdr, source, origin, doc))
    return out


def from_json_lines(text, source=""):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(d, dict) or "url" not in d:
            continue
        h = d.get("headers") or []
        pairs = list(h.items()) if isinstance(h, dict) else [tuple(x) for x in h if isinstance(x, (list, tuple)) and len(x) == 2]
        try:
            status = int(d.get("status") or 200)
        except (TypeError, ValueError):
            status = 0
        out.append(Response(str(d["url"]), status, [(str(k).lower(), str(v)) for k, v in pairs], source,
                            str(d.get("origin") or ""), bool(d.get("document", True))))
    return out


def read(path, url=""):
    with open(path, "rb") as fh:
        raw = fh.read()
    text = raw.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith("{") and '"log"' in stripped[:2000]:
        try:
            return from_har(json.loads(text), path)
        except (json.JSONDecodeError, AttributeError, TypeError, ValueError):
            pass
    if stripped.startswith("{"):
        got = from_json_lines(text, path)
        if got:
            return got
    if not url:
        m = re.search(r"^#\s*url:\s*(\S+)", text, re.M)
        url = m.group(1) if m else ""
    return from_raw(text, url or "https://unknown.invalid/", path)
