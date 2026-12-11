"""Score Web-Guard on practice websites. Seeds 1-10 were used while building; 101-160 are
held out and were run once at the end."""
import json
import os
import tempfile

from . import scan, simulate

DEV = range(1, 11)
HELD_OUT = range(101, 161)


def run(seeds):
    planted = caught = normal = normal_warned = extra = 0
    by_rule = {}
    for seed in seeds:
        with tempfile.TemporaryDirectory() as d:
            truth = simulate.make_project(d, seed)
            trust = os.path.join(d, "practice-trust.pem")
            for site in truth["sites"]:
                host = site["host"]
                fs, _, _, _ = scan.run([os.path.join(d, f"{host}.txt"), os.path.join(d, f"{host}.pem")], trust_path=trust)
                rules = {f.rule for f in fs}
                serious = {f.rule for f in fs if f.severity in ("high", "medium")}
                for p in site["planted"]:
                    planted += 1
                    hit = p in rules
                    caught += hit
                    r = by_rule.setdefault(p, [0, 0])
                    r[0] += hit
                    r[1] += 1
                if not site["planted"]:
                    normal += 1
                    normal_warned += bool(serious)
                else:
                    extra += len(serious - set(site["expect"]))
    return {"planted": f"{caught}/{planted}", "normal_sites_with_medium_or_high": f"{normal_warned}/{normal}",
            "unexpected_medium_or_high_on_planted_sites": extra,
            "by_rule": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_rule.items())}}


if __name__ == "__main__":
    print(json.dumps(run(DEV), indent=1))
