"""Run every check on a list of files or folders."""
import os
import re

from . import certcheck, checks, responses

CERT_EXT = (".pem", ".crt", ".cer", ".der")
RESP_EXT = (".txt", ".har", ".json", ".jsonl", ".headers", ".http")
HOSTLIKE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)


def files_in(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for d, dirs, fs in os.walk(p):
                dirs[:] = sorted(x for x in dirs if not x.startswith("."))
                out += [os.path.join(d, f) for f in sorted(fs)]
        else:
            out.append(p)
    return out


def host_for(path):
    stem = os.path.basename(path)
    for ext in CERT_EXT:
        if stem.lower().endswith(ext):
            stem = stem[: -len(ext)]
    return stem.lower() if HOSTLIKE.match(stem) else ""


def run(paths, url="", host="", now=None, trust_path=None, skip=("truth.json",)):
    trust = certcheck.load_trust(trust_path)
    findings, scope, problems = [], {"pages": 0, "certificates": 0, "files": 0}, []
    for f in files_in(paths):
        base = os.path.basename(f)
        if base in skip or (trust_path and os.path.abspath(f) == os.path.abspath(trust_path)):
            continue
        low = base.lower()
        try:
            if low.endswith(CERT_EXT):
                got, leaf = certcheck.check(f, host=host or host_for(f), now=now, trust=trust)
                findings += got
                scope["certificates"] += 1
            elif low.endswith(RESP_EXT):
                rs = responses.read(f, url)
                if not rs:
                    continue
                findings += checks.run(rs)
                scope["pages"] += len(rs)
            else:
                continue
            scope["files"] += 1
        except (OSError, ValueError) as e:
            problems.append(f"{f}: {e}")
    return findings, scope, problems, trust[1]
