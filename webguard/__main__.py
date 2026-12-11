"""web-guard: checks a website's security settings from saved responses and certificates.

  python3 -m webguard check PATH... [--url URL] [--host NAME] [--trust FILE] [--now DATE]
                                     [--format text|md|json|html|alerts] [--fail-on high|medium|low|none]
  python3 -m webguard simulate FOLDER [--seed N]
  python3 -m webguard evaluate dev|heldout
  python3 -m webguard badssl FOLDER [--trust FILE]
  python3 -m webguard hard

Save what to check first, for example:
  curl -sSIL https://example.org/ > example.org.txt          # headers, following redirects
  openssl s_client -connect example.org:443 -servername example.org -showcerts </dev/null > example.org.pem
or save a HAR file from the browser's network tab. Web-Guard itself never goes online.
"""
import argparse
import json
import sys
from datetime import datetime, timezone

from . import evaluate, evaluate_badssl, hard_cases, report, scan, simulate

LEVEL = {"high": 0, "medium": 1, "low": 2}


def when(s):
    d = datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="web-guard", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check saved headers, HAR files and certificates")
    c.add_argument("paths", nargs="+")
    c.add_argument("--url", default="", help="address a raw header file came from (or put '# url: ...' on its first line)")
    c.add_argument("--host", default="", help="host name a certificate must cover (default: the file name, e.g. example.org.pem)")
    c.add_argument("--trust", default=None, help="trusted roots as PEM (default: the system store)")
    c.add_argument("--now", type=when, default=None, help="check certificate dates as of this date, e.g. 2026-12-11")
    c.add_argument("--format", default="text", choices=list(report.FORMATS) + ["alerts"])
    c.add_argument("--fail-on", default="high", choices=["high", "medium", "low", "none"])
    s = sub.add_parser("simulate", help="write practice websites with planted weaknesses")
    s.add_argument("folder")
    s.add_argument("--seed", type=int, default=7)
    e = sub.add_parser("evaluate", help="score on practice websites")
    e.add_argument("split", choices=["dev", "heldout"])
    b = sub.add_parser("badssl", help="score on badssl.com's published test certificates")
    b.add_argument("folder")
    b.add_argument("--trust", default=None)
    sub.add_parser("hard", help="run the hard cases that show its limits")
    a = ap.parse_args(argv)

    if a.cmd == "simulate":
        t = simulate.make_project(a.folder, a.seed)
        bad = sum(1 for x in t["sites"] if x["planted"])
        print(f"wrote {len(t['sites'])} practice sites to {a.folder} ({bad} with planted weaknesses); trust {a.folder}/practice-trust.pem")
        return 0
    if a.cmd == "evaluate":
        print(json.dumps(evaluate.run(evaluate.DEV if a.split == "dev" else evaluate.HELD_OUT), indent=1))
        return 0
    if a.cmd == "badssl":
        print(json.dumps(evaluate_badssl.run(a.folder, a.trust), indent=1))
        return 0
    if a.cmd == "hard":
        print(hard_cases.render())
        return 0
    fs, scope, problems, store = scan.run(a.paths, url=a.url, host=a.host, now=a.now, trust_path=a.trust)
    if a.format == "alerts":
        sys.stdout.write(report.as_alerts(fs))
    else:
        sys.stdout.write(report.FORMATS[a.format](fs, scope, store, problems))
    if a.fail_on != "none" and any(LEVEL[f.severity] <= LEVEL[a.fail_on] for f in fs):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
