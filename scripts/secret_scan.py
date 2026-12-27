#!/usr/bin/env python3
"""Fallback secret scanner for powerfull-shield. Values are ALWAYS masked.

Use gitleaks or TruffleHog when installed: they know far more formats.

  secret_scan.py <folder> [--history] [--json]
  secret_scan.py --env-keys <file>      list key names, never values
Exit code: 0 nothing found, 1 possible secrets, 2 error.
"""
import argparse, json, math, os, re, subprocess, sys
from pathlib import Path

RULES = [
    ("Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("Stripe secret key (live)", r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
    ("Stripe secret key (test)", r"\b(?:sk|rk)_test_[A-Za-z0-9]{16,}\b"),
    ("Stripe webhook secret", r"\bwhsec_[A-Za-z0-9+/=]{20,}"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI API key", r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"),
    ("Google API key (may be public by design)", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("Slack token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
    ("Slack webhook", r"hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+"),
    ("SendGrid key", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("Supabase secret key", r"\bsb_secret_[A-Za-z0-9_-]{20,}"),
    ("JWT (check its role claim)", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("Connection string with password", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://[^\s:/@'\"`]*:([^\s@'\"`]{3,})@"),
    ("Hardcoded credential", r"(?i)[\"']?[\w.-]*(?:secret|passwo?rd|passwd|api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token)[\w-]*[\"']?\s*(?::(?!:)|=>|=(?!=))\s*[\"'`]([^\"'`\s]{8,})[\"'`]"),
    ("Insecure fallback secret", r"(?i)(?:secret|key|token|password)\w*[\"'\])]*\s*(?:\|\||\?\?)\s*[\"'`]([^\"'`]{1,})[\"'`]"),
]
ENV_RULE = re.compile(r"(?i)^\s*(?:export\s+)?[\w.-]*(?:secret|passw|api_?key|private_?key|token|_key)[\w.-]*\s*=\s*[\"']?([^\s\"'#]{8,})")
COMPILED = [(n, re.compile(p)) for n, p in RULES]
PLACEHOLDER = re.compile(r"(?i)^(?:.*(?:your[_-]|example|changeme|placeholder|dummy|xxxx|\.\.\.).*|<.*>|\$\{?.*|process\.env.*|%.*%|\*+|\{\{.*)$")
SKIP = {"node_modules", ".git", "venv", ".venv", "__pycache__", "vendor", ".cache", "coverage", "strix_runs"}
LOCKS = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "composer.lock", "poetry.lock",
         "uv.lock", "cargo.lock", "go.sum", "gemfile.lock"}
BINARY = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".pdf", ".zip", ".gz", ".woff", ".woff2",
          ".ttf", ".otf", ".eot", ".mp4", ".mp3", ".exe", ".dll", ".wasm", ".so", ".node", ".sqlite", ".db"}
MAX = 5_000_000


def mask(v):
    return "****" + v[-4:] if len(v) >= 20 else "****"


def entropy(v):
    return -sum(v.count(c) / len(v) * math.log2(v.count(c) / len(v)) for c in set(v)) if v else 0


def find(line, env_file=False):
    """Return [(rule, secret)] for one line. The caller must mask the secret."""
    hits, spans = [], []
    if len(line) > 200_000:
        line = line[:200_000]
    for name, rx in COMPILED:
        for m in rx.finditer(line):
            val = m.group(1) if m.groups() else m.group(0)
            if any(s < m.end() and m.start() < e for s, e in spans):
                continue
            if name != "Insecure fallback secret" and PLACEHOLDER.match(val):
                continue
            if name == "Hardcoded credential" and entropy(val) < 2.5:
                continue
            spans.append(m.span())
            hits.append((name, val))
    if env_file and not hits:
        m = ENV_RULE.match(line)
        if m and not PLACEHOLDER.match(m.group(1)):
            hits.append(("Secret in env file", m.group(1)))
    return hits


def is_env(name):
    return bool(re.match(r"^\.env(\.|$)|.*\.env$", name))


def scan_tree(root):
    out, skipped = [], []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP]
        for f in files:
            p = Path(d) / f
            if p.is_symlink() or p.suffix.lower() in BINARY or f.lower() in LOCKS:
                continue
            rel = p.relative_to(root).as_posix()
            try:
                if p.stat().st_size > MAX:
                    skipped.append(rel)
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                skipped.append(rel)
                continue
            for n, line in enumerate(text.splitlines(), 1):
                for rule, val in find(line, is_env(f)):
                    out.append({"where": "tree", "rule": rule, "file": rel, "line": n, "masked": mask(val)})
    return out, skipped


def scan_history(root):
    cmd = ["git", "-C", str(root), "log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff",
           "--no-textconv", "--format=commit %H"]
    out, seen, commit, name = [], set(), "", ""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="ignore")
    for line in proc.stdout:
        if line.startswith("commit ") and len(line) >= 47:
            commit = line[7:17]
        elif line.startswith("+++ "):
            name = line[6:].strip()
        elif line.startswith("+") and Path(name).name.lower() not in LOCKS:
            for rule, val in find(line[1:], is_env(Path(name).name)):
                if (rule, name, val) in seen:
                    continue
                seen.add((rule, name, val))
                out.append({"where": "history", "rule": rule, "file": name, "commit": commit, "masked": mask(val)})
    err = proc.stderr.read()
    if proc.wait() != 0:
        raise RuntimeError(err.strip()[:300] or "git log failed")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder", nargs="?")
    ap.add_argument("--history", action="store_true", help="also scan every commit on all branches")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--env-keys", metavar="FILE")
    a = ap.parse_args()
    if a.env_keys:
        for line in Path(a.env_keys).read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=(.*)", line)
            if m:
                print(m.group(1), "(set)" if m.group(2).strip().strip("\"'") else "(empty)")
        return 0
    if not a.folder or not Path(a.folder).is_dir():
        ap.error("give an existing folder, or --env-keys FILE")
    root = Path(a.folder).resolve()
    found, skipped = scan_tree(root)
    note = ""
    if a.history:
        try:
            now = {(x["rule"], x["file"], x["masked"]) for x in found}
            hist = scan_history(root)
            for x in found:
                x["also_in_history"] = any((h["rule"], h["file"], h["masked"]) == (x["rule"], x["file"], x["masked"]) for h in hist)
            found += [h for h in hist if (h["rule"], h["file"], h["masked"]) not in now]
        except (OSError, RuntimeError) as e:
            note = f"HISTORY NOT SCANNED: {e}"
    if a.json:
        print(json.dumps({"findings": found, "not_scanned": skipped, "note": note}, indent=2))
    else:
        for x in found:
            print(f"{x['rule']}: {x['file']}:{x.get('line', 'commit ' + x.get('commit', ''))} {x['masked']}" + (" (also in git history)" if x.get("also_in_history") else ""))
        print(f"{len(found)} possible secret(s). Fallback scanner: common formats only, confirm each one.")
        if skipped:
            print("Not scanned (too large or unreadable):", ", ".join(skipped[:10]))
        if note:
            print(note)
    return 2 if note else (1 if found else 0)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
