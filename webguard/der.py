"""A small DER and X.509 reader, enough to check a certificate without any extra packages.
It reads; it never checks a signature."""
import base64
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone


class DERError(ValueError):
    pass


def tlv(data, i=0):
    """(tag, value start, value end) of the element at i."""
    if i + 2 > len(data):
        raise DERError("truncated")
    tag = data[i]
    if tag & 0x1F == 0x1F:
        raise DERError("long tags are not used in certificates")
    ln = data[i + 1]
    j = i + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or j + n > len(data):
            raise DERError("bad length")
        ln = int.from_bytes(data[j:j + n], "big")
        j += n
    if j + ln > len(data):
        raise DERError("truncated")
    return tag, j, j + ln


def children(data, start, end):
    out = []
    i = start
    while i < end:
        tag, s, e = tlv(data, i)
        if e > end:
            raise DERError("child runs past its parent")
        out.append((tag, s, e))
        i = e
    return out


def oid(b):
    if not b:
        raise DERError("empty OID")
    parts = [b[0] // 40 if b[0] < 80 else 2, b[0] % 40 if b[0] < 80 else b[0] - 80]
    n = 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


SIG = {"1.2.840.113549.1.1.4": "md5-rsa", "1.2.840.113549.1.1.5": "sha1-rsa", "1.2.840.113549.1.1.11": "sha256-rsa",
       "1.2.840.113549.1.1.12": "sha384-rsa", "1.2.840.113549.1.1.13": "sha512-rsa", "1.2.840.113549.1.1.14": "sha224-rsa",
       "1.2.840.113549.1.1.10": "rsa-pss", "1.2.840.113549.1.1.2": "md2-rsa",
       "1.2.840.10045.4.1": "sha1-ecdsa", "1.2.840.10045.4.3.1": "sha224-ecdsa", "1.2.840.10045.4.3.2": "sha256-ecdsa",
       "1.2.840.10045.4.3.3": "sha384-ecdsa", "1.2.840.10045.4.3.4": "sha512-ecdsa", "1.3.101.112": "ed25519", "1.3.101.113": "ed448",
       "1.2.840.10040.4.3": "sha1-dsa", "2.16.840.1.101.3.4.3.2": "sha256-dsa"}
CURVES = {"1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384), "1.3.132.0.35": ("P-521", 521),
          "1.3.132.0.10": ("secp256k1", 256), "1.2.840.10045.3.1.1": ("P-192", 192), "1.3.132.0.33": ("P-224", 224)}
NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
         "1.2.840.113549.1.9.1": "emailAddress", "2.5.4.5": "serialNumber"}
STRINGS = {0x0C: "utf-8", 0x13: "latin-1", 0x14: "latin-1", 0x16: "latin-1", 0x1A: "latin-1", 0x1E: "utf-16-be", 0x1C: "utf-32-be"}


@dataclass
class Cert:
    der: bytes
    subject: list = field(default_factory=list)      # [(short name, value)]
    issuer: list = field(default_factory=list)
    not_before: datetime = None
    not_after: datetime = None
    sig: str = ""
    key: str = ""            # RSA | EC | Ed25519 | DSA | other
    bits: int = 0
    curve: str = ""
    dns: list = field(default_factory=list)
    ips: list = field(default_factory=list)
    ca: bool = False
    serial: str = ""
    version: int = 1

    @property
    def sha256(self):
        return hashlib.sha256(self.der).hexdigest()

    def name(self, which="subject"):
        return ", ".join(f"{k}={v}" for k, v in getattr(self, which))

    def cn(self, which="subject"):
        vals = [v for k, v in getattr(self, which) if k == "CN"]
        return vals[-1] if vals else ""

    @property
    def self_issued(self):
        return self.subject == self.issuer


def _time(tag, b):
    s = b.decode("ascii")
    if tag == 0x17:
        m = re.fullmatch(r"(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z", s)
        if not m:
            raise DERError("bad UTCTime")
        y = int(m.group(1))
        y += 2000 if y < 50 else 1900
        rest = [int(x or 0) for x in m.groups()[1:]]
        return datetime(y, *rest, tzinfo=timezone.utc)
    m = re.fullmatch(r"(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z", s)
    if not m:
        raise DERError("bad GeneralizedTime")
    return datetime(*map(int, m.groups()), tzinfo=timezone.utc)


def _name(d, s, e):
    out = []
    for _, rs, re_ in children(d, s, e):
        for _, as_, ae in children(d, rs, re_):
            parts = children(d, as_, ae)
            if len(parts) < 2:
                continue
            (_, os_, oe), (vt, vs, ve) = parts[0], parts[1]
            o = oid(d[os_:oe])
            try:
                val = d[vs:ve].decode(STRINGS.get(vt, "latin-1"))
            except UnicodeDecodeError:
                val = d[vs:ve].decode("latin-1")
            out.append((NAMES.get(o, o), val))
    return out


def _alg(d, s, e):
    parts = children(d, s, e)
    return oid(d[parts[0][1]:parts[0][2]]), (parts[1] if len(parts) > 1 else None)


def parse_cert(der):
    c = Cert(der=bytes(der))
    d = c.der
    tag, s, e = tlv(d)
    if tag != 0x30:
        raise DERError("not a certificate")
    top = children(d, s, e)
    if len(top) != 3:
        raise DERError("certificate needs three parts")
    sig_oid, _ = _alg(d, top[1][1], top[1][2])
    c.sig = SIG.get(sig_oid, sig_oid)
    tbs = children(d, top[0][1], top[0][2])
    k = 0
    if tbs[0][0] == 0xA0:
        vt, vs, ve = tlv(d, tbs[0][1])
        c.version = int.from_bytes(d[vs:ve], "big") + 1
        k = 1
    c.serial = d[tbs[k][1]:tbs[k][2]].hex().upper().lstrip("0") or "0"
    c.issuer = _name(d, tbs[k + 2][1], tbs[k + 2][2])
    times = children(d, tbs[k + 3][1], tbs[k + 3][2])
    c.not_before = _time(times[0][0], d[times[0][1]:times[0][2]])
    c.not_after = _time(times[1][0], d[times[1][1]:times[1][2]])
    c.subject = _name(d, tbs[k + 4][1], tbs[k + 4][2])
    spki = children(d, tbs[k + 5][1], tbs[k + 5][2])
    key_oid, params = _alg(d, spki[0][1], spki[0][2])
    bits = d[spki[1][1] + 1:spki[1][2]]            # skip the unused-bits byte
    if key_oid == "1.2.840.113549.1.1.1":
        c.key = "RSA"
        _, ks, ke = tlv(bits)
        mod = children(bits, ks, ke)[0]
        c.bits = int.from_bytes(bits[mod[1]:mod[2]], "big").bit_length()
    elif key_oid == "1.2.840.10045.2.1":
        c.key = "EC"
        if params and params[0] == 0x06:
            c.curve, c.bits = CURVES.get(oid(d[params[1]:params[2]]), (oid(d[params[1]:params[2]]), 0))
    elif key_oid in ("1.3.101.112", "1.3.101.113"):
        c.key, c.bits = ("Ed25519", 256) if key_oid.endswith("112") else ("Ed448", 456)
    elif key_oid == "1.2.840.10040.4.1":
        c.key = "DSA"
        if params and params[0] == 0x30:
            p = children(d, params[1], params[2])[0]
            c.bits = int.from_bytes(d[p[1]:p[2]], "big").bit_length()
    elif key_oid == "1.2.840.113549.1.1.10":
        c.key = "RSA-PSS"
        _, ks, ke = tlv(bits)
        mod = children(bits, ks, ke)[0]
        c.bits = int.from_bytes(bits[mod[1]:mod[2]], "big").bit_length()
    else:
        c.key = key_oid
    for t, s2, e2 in tbs[k + 6:]:
        if t != 0xA3:
            continue
        _, xs, xe = tlv(d, s2)
        for _, es, ee in children(d, xs, xe):
            parts = children(d, es, ee)
            ext = oid(d[parts[0][1]:parts[0][2]])
            val = parts[-1]
            if ext == "2.5.29.17":
                _, ss, se = tlv(d, val[1])
                for gt, gs, ge in children(d, ss, se):
                    if gt == 0x82:
                        c.dns.append(d[gs:ge].decode("latin-1"))
                    elif gt == 0x87 and ge - gs in (4, 16):
                        c.ips.append(str(ipaddress.ip_address(d[gs:ge])))
            elif ext == "2.5.29.19":
                _, bs, be = tlv(d, val[1])
                for bt, b1, b2 in children(d, bs, be):
                    if bt == 0x01:
                        c.ca = d[b1:b2] != b"\x00"
    return c


PEM = re.compile(rb"-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----(.*?)-----END (?:X509 |TRUSTED )?CERTIFICATE-----", re.S)


def read_certs(data):
    """Certificates from PEM text (any number) or one DER blob. Returns (certs, problems)."""
    certs, problems = [], []
    blobs = [m.group(1) for m in PEM.finditer(data)]
    if blobs:
        ders = []
        for b in blobs:
            try:
                ders.append(base64.b64decode(re.sub(rb"\s+", b"", b), validate=True))
            except ValueError:
                problems.append("a PEM block is not valid base64")
    else:
        ders = [data]
    for der in ders:
        try:
            certs.append(parse_cert(der))
        except (DERError, IndexError, ValueError, UnicodeDecodeError) as e:
            problems.append(f"could not read a certificate ({e})")
    return certs, problems
