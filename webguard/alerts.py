"""The shared alert format every tool in the set can write, so the hub can join them.

One JSON object per line ("defence-alert/1"):
  schema     "defence-alert/1"
  tool       which tool raised it, e.g. "file-sentry"
  layer      network | dns | email | endpoint | host-config | identity | code | dependencies | web | intel
  time       when it happened (ISO 8601, UTC) or when the check ran
  severity   high | medium | low
  title      one line in plain words
  technique  MITRE ATT&CK id, or "" when none fits
  host       machine name or IP the alert is about ("" if none)
  user       account involved ("" if none)
  ip         other IP address involved ("" if none)
  entity     the thing itself: a file path, a domain, a package, a rule
  evidence   the facts behind it
  next_step  what to do
"""
import json
from datetime import datetime, timezone

SCHEMA = "defence-alert/1"
FIELDS = ["schema", "tool", "layer", "time", "severity", "title", "technique", "host", "user", "ip", "entity", "evidence", "next_step"]


def now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def make(tool, layer, severity, title, technique="", host="", user="", ip="", entity="", evidence="", next_step="", time=None):
    return {"schema": SCHEMA, "tool": tool, "layer": layer, "time": time or now(), "severity": severity, "title": title,
            "technique": technique, "host": host, "user": user, "ip": ip, "entity": entity, "evidence": evidence, "next_step": next_step}


def dumps(alerts):
    return "".join(json.dumps(a, ensure_ascii=False) + "\n" for a in alerts)
