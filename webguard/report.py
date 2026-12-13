import html
import json

from . import alerts

RANK = {"high": 0, "medium": 1, "low": 2}


def ordered(fs):
    return sorted(fs, key=lambda f: (RANK[f.severity], f.target, f.rule))


def counts(fs):
    c = {"high": 0, "medium": 0, "low": 0}
    for f in fs:
        c[f.severity] += 1
    return c


def scope_line(scope, store):
    s = f"{scope['pages']} responses and {scope['certificates']} certificate files"
    return s + (f", trust store {store}" if store else ", no trust store found, so chains were not checked")


def text(fs, scope, store, problems=()):
    c = counts(fs)
    out = [f"Web-Guard: {c['high']} high, {c['medium']} medium, {c['low']} low ({scope_line(scope, store)})", ""]
    for f in ordered(fs):
        out += [f"[{f.severity.upper():6}] {f.title}", f"         {f.target}", f"         {f.evidence}", f"         -> {f.next_step}"]
    out += [f"could not read {p}" for p in problems]
    return "\n".join(out) + "\n"


def markdown(fs, scope, store, problems=()):
    c = counts(fs)
    out = ["# Web-Guard report", "", f"{scope_line(scope, store)}: **{c['high']} high**, {c['medium']} medium, {c['low']} low.", "",
           "| Severity | Finding | Where | Evidence | Fix |", "|---|---|---|---|---|"]
    for f in ordered(fs):
        out.append("| " + " | ".join(x.replace("|", "\\|") for x in (f.severity, f.title, f.target, f.evidence, f.next_step)) + " |")
    if problems:
        out += ["", "Could not read: " + ", ".join(problems)]
    return "\n".join(out) + "\n"


def as_json(fs, scope, store, problems=()):
    return json.dumps({"tool": "web-guard", "scope": scope, "trust_store": store, "counts": counts(fs), "problems": list(problems),
                       "findings": [f.__dict__ for f in ordered(fs)]}, indent=1) + "\n"


def as_html(fs, scope, store, problems=()):
    c = counts(fs)
    rows = "".join(f"<tr class='{f.severity}'><td>{f.severity}</td><td>{html.escape(f.title)}</td><td>{html.escape(f.target)}</td>"
                   f"<td>{html.escape(f.evidence)}</td><td>{html.escape(f.next_step)}</td></tr>" for f in ordered(fs))
    return f"""<!doctype html><html lang='en'><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="Web-Guard report: findings and next steps."><link rel="icon" href="data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2032%2032%27%3E%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%277%27%20fill%3D%27%23060b1f%27%2F%3E%3Ctext%20x%3D%2716%27%20y%3D%2721.5%27%20font-family%3D%27monospace%27%20font-size%3D%2715%27%20font-weight%3D%27700%27%20text-anchor%3D%27middle%27%20fill%3D%27%23fdc500%27%3EWG%3C%2Ftext%3E%3C%2Fsvg%3E"><title>Web-Guard report</title>
<style>body{{background:#0b1020;color:#e6edf3;font:14px ui-monospace,Menlo,Consolas,monospace;margin:2em}}h1{{color:#ffd166}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #23304d;padding:6px;vertical-align:top}}th{{background:#12203d;color:#7cc4ff;text-align:left}}.high td:first-child{{color:#ff6b6b}}.medium td:first-child{{color:#ffd166}}.low td:first-child{{color:#7cc4ff}}@media(max-width:700px){{body{{margin:12px!important;padding:8px!important}}table{{display:block;overflow-x:auto;max-width:100%}}pre{{white-space:pre-wrap}}}}</style>
<h1>$ web-guard</h1><p>{html.escape(scope_line(scope, store))}: {c['high']} high, {c['medium']} medium, {c['low']} low.</p>
<table><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Evidence</th><th>Fix</th></tr>{rows}</table>
"""


def as_alerts(fs):
    out = []
    for f in ordered(fs):
        host = f.target.split("://", 1)[-1].split("/", 1)[0].split(" ", 1)[0]
        out.append(alerts.make("web-guard", "web", f.severity, f.title, technique=f.technique, host=host, entity=f.target,
                               evidence=f.evidence, next_step=f.next_step))
    return alerts.dumps(out)


FORMATS = {"text": text, "md": markdown, "json": as_json, "html": as_html}
