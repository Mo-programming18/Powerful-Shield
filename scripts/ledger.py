#!/usr/bin/env python3
"""Assessment ledger for powerfull-shield: init, validate, render.

  ledger.py init discovery.json --out ledger.json
  ledger.py validate ledger.json --stage initial|final
  ledger.py set ledger.json API-03,DB-06 --status PASS --method dynamic --evidence "..."
  ledger.py set ledger.json INT --status "NOT APPLICABLE" --reason "..."   (unassessed checks of a module)
  ledger.py render ledger.json [--findings]
"""
import argparse, json, re, sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from secret_scan import find  # noqa: E402

REFS = Path(__file__).resolve().parent.parent / "references"
STATUSES = ("PASS", "VULNERABLE", "NEEDS FIX", "NOT APPLICABLE", "NOT VERIFIED")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
METHODS = ("static", "dynamic", "tool", "config")
FSTATUS = ("open", "fix-unverified", "fixed", "accepted")
UNTOUCHED = "Not assessed yet"


def catalogue():
    """{module: [(check id, title)]} read from the reference headings."""
    out = {}
    for f in sorted(REFS.glob("*.md")):
        for m in re.finditer(r"^### ([A-Z]+)-(\d\d) — (.+)$", f.read_text(encoding="utf-8"), re.M):
            out.setdefault(m.group(1), []).append((f"{m.group(1)}-{m.group(2)}", m.group(3).strip()))
    return out


def init(a):
    disc = json.loads(Path(a.discovery).read_text(encoding="utf-8"))
    out = Path(a.out)
    if out.exists() and not a.force:
        sys.exit(f"{out} exists. Use --force to replace it.")
    cat, checks = catalogue(), []
    for mod, info in disc["modules"].items():
        if info["applicable"]:
            checks += [{"id": i, "title": t, "status": "NOT VERIFIED", "method": "", "evidence": "",
                        "reason": UNTOUCHED, "findings": []} for i, t in cat[mod]]
    led = {"project": disc["project"], "date": date.today().isoformat(), "scope": "", "modules": disc["modules"],
           "checks": checks, "findings": []}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(led, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{out}: {len(checks)} checks in {sum(m['applicable'] for m in disc['modules'].values())} modules")


def problems(led, stage):
    err, cat = [], catalogue()
    if not led.get("scope"):
        err.append("scope: say what was assessed and what was not")
    ids = [c.get("id") for c in led["checks"]]
    fids = [f.get("id") for f in led["findings"]]
    for name, xs in (("check", ids), ("finding", fids)):
        err += [f"duplicate {name} {x}" for x in sorted({str(x) for x in xs if xs.count(x) > 1})]
    for mod in cat:
        info = led["modules"].get(mod)
        if not info or not info.get("reason"):
            err.append(f"module {mod}: needs applicable and a reason")
        elif info["applicable"]:
            err += [f"{i}: missing (module {mod} is active)" for i, _ in cat[mod] if i not in ids]
    by_id = {f.get("id"): f for f in led["findings"]}
    linked = set()
    for c in led["checks"]:
        i, st = c.get("id"), c.get("status")
        links = c.get("findings") or []
        linked.update(links)
        err += [f"{i}: unknown finding {x}" for x in links if x not in by_id]
        fs = [by_id[x] for x in links if x in by_id]
        if st not in STATUSES:
            err.append(f"{i}: invalid status {st!r}")
        if st in ("PASS", "VULNERABLE", "NEEDS FIX"):
            if not str(c.get("evidence", "")).strip():
                err.append(f"{i}: {st} without evidence")
            if c.get("method") not in METHODS:
                err.append(f"{i}: {st} needs method {'/'.join(METHODS)}")
        if st in ("NOT APPLICABLE", "NOT VERIFIED"):
            if not c.get("reason") or c.get("reason") == UNTOUCHED:
                err.append(f"{i}: {st} needs a specific reason")
        live = [f for f in fs if f.get("status") != "fixed"]
        if st == "VULNERABLE" and not any(f.get("state") == "confirmed" for f in live):
            err.append(f"{i}: VULNERABLE needs an unresolved, confirmed finding")
        if st == "NEEDS FIX" and not live:
            err.append(f"{i}: NEEDS FIX needs an unresolved finding")
        if st in ("PASS", "NOT APPLICABLE") and live:
            err.append(f"{i}: {st} but {live[0]['id']} is not fixed")
        if any(f.get("status") == "fixed" for f in fs) and c.get("initial_status") not in ("VULNERABLE", "NEEDS FIX"):
            err.append(f"{i}: record initial_status, since a linked finding was fixed")
    for f in led["findings"]:
        i = f.get("id")
        for k in ("title", "files", "evidence", "impact", "remediation"):
            if not f.get(k):
                err.append(f"{i}: missing {k}")
        if f.get("severity") not in SEVERITIES:
            err.append(f"{i}: invalid severity {f.get('severity')!r}")
        if f.get("state") not in ("confirmed", "potential"):
            err.append(f"{i}: state must be confirmed or potential")
        if f.get("status") not in FSTATUS:
            err.append(f"{i}: invalid status {f.get('status')!r}")
        if i not in linked:
            err.append(f"{i}: not linked from any check")
        v = f.get("verification") or {}
        if f.get("status") == "fixed":
            if v.get("result") != "passed" or not v.get("evidence") or v.get("method") not in METHODS:
                err.append(f"{i}: fixed needs verification method, result 'passed' and evidence of the re-test")
            if stage == "initial":
                err.append(f"{i}: fixed before the initial report")
        if f.get("status") == "accepted" and not f.get("accepted_reason"):
            err.append(f"{i}: accepted needs accepted_reason (the user's decision)")

    def walk(x, path):
        if isinstance(x, dict):
            for k, v in x.items():
                walk(v, f"{path}.{k}" if path else k)
        elif isinstance(x, list):
            for n, v in enumerate(x):
                walk(v, f"{path}[{x[n].get('id', n) if isinstance(v, dict) else n}]")
        elif isinstance(x, str):
            for line in x.splitlines():
                err.extend(f"{path}: looks like a secret ({r}). Redact it" for r, _ in find(line))
    walk(led, "")
    return err


def validate(a):
    led = json.loads(Path(a.ledger).read_text(encoding="utf-8"))
    err = problems(led, a.stage)
    for text in a.report or []:
        for n, line in enumerate(Path(text).read_text(encoding="utf-8").splitlines(), 1):
            err += [f"{text}:{n}: looks like a secret ({r}). Redact it" for r, _ in find(line)]
    for e in err:
        print("PROBLEM", e)
    print(f"{len(err)} problem(s)." if err else f"Ledger is valid for the {a.stage} report.")
    return 1 if err else 0


def set_checks(a):
    path = Path(a.ledger)
    led = json.loads(path.read_text(encoding="utf-8"))
    chosen = []
    for want in a.checks.split(","):
        want = want.strip()
        if want in led["modules"]:
            if a.status not in ("NOT APPLICABLE", "NOT VERIFIED"):
                sys.exit(f"{want}: {a.status} must be set check by check, since each needs its own evidence")
            hit = [c for c in led["checks"] if c["id"].startswith(want + "-") and c["reason"] == UNTOUCHED]
        else:
            hit = [c for c in led["checks"] if c["id"] == want]
        if not hit:
            sys.exit(f"{want}: no such check, or nothing left to set. Nothing was changed")
        chosen += hit
    for c in chosen:
        if a.keep_initial and not c.get("initial_status"):
            c["initial_status"] = c["status"]
        c.update(status=a.status, method=a.method, evidence=a.evidence, reason=a.reason)
        if a.finding:
            c["findings"] = sorted(set(c.get("findings") or []) | set(a.finding.split(",")))
    path.write_text(json.dumps(led, indent=2, ensure_ascii=False), encoding="utf-8")
    left = sum(c["reason"] == UNTOUCHED for c in led["checks"])
    print(f"{len(chosen)} check(s) set to {a.status}. {left} not assessed yet.")


def render_findings(led):
    order = {s: n for n, s in enumerate(SEVERITIES)}
    for f in sorted(led["findings"], key=lambda f: (order[f["severity"]], f["state"] != "confirmed", f["id"])):
        print(f"### {f['id']} — {f['title']}\n")
        print(f"**{f['severity']}** · {f['state']} · {f['status']}" + (f" · {f['mapping']}" if f.get("mapping") else "") + "  ")
        print("**Affected:** " + ", ".join(f"`{x}`" for x in f["files"]) + "\n")
        for label, key in (("Evidence", "evidence"), ("Impact", "impact"), ("Remediation", "remediation"), ("Accepted because", "accepted_reason")):
            if f.get(key):
                print(f"**{label}.** {f[key]}\n")
        v = f.get("verification") or {}
        if v.get("result"):
            print(f"**Verification.** {v['result']} ({v.get('method', '')}): {v.get('evidence', '')}\n")


def render(a):
    led = json.loads(Path(a.ledger).read_text(encoding="utf-8"))
    if a.findings:
        return render_findings(led)
    cell = lambda s: re.sub(r"\s+", " ", str(s)).replace("|", "\\|").strip()
    n = {s: sum(c["status"] == s for c in led["checks"]) for s in STATUSES}
    print("**Checks:** " + " · ".join(f"{s} {v}" for s, v in n.items()) + "\n")
    print("| Severity | Total | Open | Fix unverified | Fixed | Accepted |\n|---|---|---|---|---|---|")
    for s in SEVERITIES:
        fs = [f for f in led["findings"] if f["severity"] == s]
        k = lambda st: sum(f["status"] == st for f in fs)
        print(f"| {s} | {len(fs)} | {k('open')} | {k('fix-unverified')} | {k('fixed')} | {k('accepted')} |")
    print("\n| Module | Active | Reason |\n|---|---|---|")
    for m, i in led["modules"].items():
        print(f"| {m} | {'yes' if i['applicable'] else 'no'} | {cell(i['reason'])} |")
    print("\n| Check | Status | Method | Evidence or reason | Findings |\n|---|---|---|---|---|")
    for c in led["checks"]:
        was = f" (was {c['initial_status']})" if c.get("initial_status") and c["initial_status"] != c["status"] else ""
        print(f"| {c['id']} {cell(c['title'])} | {c['status']}{was} | {c.get('method') or '-'} | "
              f"{cell(c.get('evidence') or c.get('reason') or '-')} | {', '.join(c.get('findings') or []) or '-'} |")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("discovery"); p.add_argument("--out", required=True)
    p.add_argument("--force", action="store_true"); p.set_defaults(fn=init)
    p = sub.add_parser("validate"); p.add_argument("ledger"); p.add_argument("--stage", choices=("initial", "final"), required=True)
    p.add_argument("--report", action="append", help="also check this report file for secrets"); p.set_defaults(fn=validate)
    p = sub.add_parser("render"); p.add_argument("ledger")
    p.add_argument("--findings", action="store_true", help="print finding blocks instead of the tables"); p.set_defaults(fn=render)
    p = sub.add_parser("set"); p.add_argument("ledger"); p.add_argument("checks", help="check IDs or a module name, comma separated")
    p.add_argument("--status", choices=STATUSES, required=True); p.add_argument("--method", choices=METHODS, default="")
    p.add_argument("--evidence", default=""); p.add_argument("--reason", default=""); p.add_argument("--finding", default="")
    p.add_argument("--keep-initial", action="store_true", help="remember the earlier status, after a verified fix"); p.set_defaults(fn=set_checks)
    a = ap.parse_args()
    return a.fn(a) or 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
