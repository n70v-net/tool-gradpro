"""Turns the plain read-only templates of projectdiscovery/nuclei-templates (MIT) into data/nuclei-checks.json.
Kept: one GET of fixed paths, status + word/regex matchers. Everything else (CVE and exploit templates, payloads, raw
requests, default logins, out-of-band callbacks, fuzzing) is left out on purpose.
usage: uv run --with pyyaml tools/import_nuclei.py <clone of nuclei-templates>"""
import json, re, subprocess, sys
from collections import Counter
from pathlib import Path
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
import webscan  # noqa: E402

repo = Path(sys.argv[1])
BAD_TAGS = {"intrusive", "dos", "fuzz", "fuzzing", "rce", "default-login", "bruteforce", "brute-force", "oast", "sqli", "lfi", "ssrf", "xxe", "ssti", "upload", "takeover", "exploit", "cve", "kev", "token-spray"}
SEV = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "info": "معلومة"}
out, skipped = [], Counter()

def convert(doc):
    info = doc.get("info", {})
    tags = {t.strip() for t in str(info.get("tags", "")).split(",")}
    requests = doc.get("http") or []
    if tags & BAD_TAGS: return "خطرة أو استغلال"
    if len(requests) != 1 or doc.get("flow") or doc.get("variables") or doc.get("code"): return "خطوات متعددة"
    q = requests[0]
    if set(q) - {"method", "path", "matchers", "matchers-condition", "stop-at-first-match", "max-redirects", "redirects", "host-redirects", "extractors"}: return "طلب خاص"
    if q.get("method") != "GET": return "ليست GET"
    paths = []
    for p in q.get("path", []):
        m = re.fullmatch(r"\{\{(BaseURL|RootURL)\}\}(/[\w./-]{1,100})?", str(p))
        if not m: return "مسار فيه متغيرات أو استعلام"
        path = m.group(2) or "/"
        if webscan.RISKY.search(path): return "مسار ممكن يغير شي"
        paths.append(path)
    matchers, status, groups = q.get("matchers") or [], [], []
    for m in matchers:
        if m.get("negative"): return "شرط معقد"
        if m.get("type") == "status": status += m.get("status", [])
        elif m.get("type") in ("word", "regex") and m.get("part", "body") in ("body", "header", "all"):
            values = m.get("words") if m["type"] == "word" else m.get("regex")
            if m.get("encoding") or any("{{" in str(v) for v in values): return "شرط معقد"
            if m["type"] == "regex":
                try: [re.compile(v) for v in values]
                except re.error: return "تعبير ما تدعمه بايثون"
                if any(re.search(r"(\([^)]*[+*]\)[+*{])", v) for v in values): return "تعبير بطيء"
            groups.append({"part": m.get("part", "body"), "kind": m["type"], "any": m.get("condition", "or") == "or", "values": [str(v) for v in values],
                           "nocase": bool(m.get("case-insensitive"))})
        else: return "نوع شرط غير مدعوم"
    # demand a success status and something written in the page, so a "not found" page can never match
    if q.get("matchers-condition") != "and" or not status or not groups or not set(status) <= {200}: return "بدون شرط 200 ومحتوى"
    if not any(g["part"] == "body" and len("".join(g["values"])) >= 8 for g in groups): return "دليل ضعيف"
    cwe = (info.get("classification") or {}).get("cwe-id") or ""
    out.append({"id": doc["id"], "severity": SEV.get(str(info.get("severity", "info")).lower(), "معلومة"), "name": str(info.get("name", doc["id"]))[:120],
                "about": " ".join(str(info.get("description", "")).split())[:240], "cwe": str(cwe).upper(), "paths": paths[:4], "groups": groups})

for folder in ("exposures", "misconfiguration", "exposed-panels"):
    for f in sorted((repo / "http" / folder).rglob("*.yaml")):
        why = convert(yaml.safe_load(f.read_text()) or {})
        if why: skipped[why] += 1
        else: out[-1]["source"] = str(f.relative_to(repo))

# test each one before it is shipped: a page holding its own evidence must match, "not found" pages must not
def sample(c):
    words = [w for g in c["groups"] if g["kind"] == "word" for w in g["values"]]
    return {"status": 200, "headers": {"x": "\n".join(w for g in c["groups"] if g["part"] != "body" for w in g["values"])}, "body": "\n".join(words)}
kept, untested = [], 0
BLANK = [{"status": 404, "headers": {}, "body": "<html>not found</html>"},
         {"status": 200, "headers": {"content-type": "text/html"}, "body": "<!doctype html><html><head><title>Home</title></head><body><a href='/login'>login</a> password admin dashboard</body></html>"}]
for c in out:
    if any(webscan.nuclei_match(c, b) for b in BLANK): skipped["إنذار كاذب على صفحة عادية"] += 1
    elif all(g["kind"] == "word" for g in c["groups"]) and not webscan.nuclei_match(c, sample(c)): skipped["فشل اختباره"] += 1
    else:
        untested += any(g["kind"] == "regex" for g in c["groups"])
        kept.append(c)
commit = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%h %cs"], capture_output=True, text=True).stdout.strip()
(Path(__file__).parent.parent / "app/data/nuclei-checks.json").write_text(json.dumps({"source": "github.com/projectdiscovery/nuclei-templates", "licence": "MIT", "commit": commit, "checks": kept}, ensure_ascii=False, separators=(",", ":")))
(Path(__file__).parent.parent / "app/data/LICENSE-nuclei-templates.txt").write_text((repo / "LICENSE.md").read_text())
print(len(kept), "kept;", len({p for c in kept for p in c["paths"]}), "paths;", untested, "regex ones without a positive sample;", dict(skipped), commit)
print(Counter(c["severity"] for c in kept))
