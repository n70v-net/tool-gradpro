"""Reads a folder of code the owner picks. Nothing in it is run or changed. Library versions are only sent to osv.dev
when the owner asks for that check."""
import json, os, re, urllib.request
from pathlib import Path

import hostcheck, paths

SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", "vendor", "dist", "build", "target", "bin", "obj", ".next"}
CODE = {".py", ".js", ".ts", ".jsx", ".tsx", ".vue", ".php", ".java", ".cs", ".go", ".rb", ".ps1", ".sh", ".html", ".css", ".sql", ".json", ".yml", ".yaml", ".env", ".ini", ".toml", ".xml", ".txt"}
MAX_FILES, MAX_SIZE = 8000, 1_000_000

def rules():
    good, bad = [], []
    for f in sorted((paths.APP / "rules-code").glob("*.json")):
        for r in json.loads(f.read_text(encoding="utf-8"))["rules"]:
            ok = hostcheck.matches(r, r["test"]["bad"]) and not hostcheck.matches(r, r["test"]["good"])
            (good if ok else bad).append(r)
    return good, bad

def files(folder):
    root = Path(folder.strip().strip('"'))
    if not folder.strip() or not root.is_dir():
        raise ValueError("اختر مجلد المشروع أولاً")
    if root == Path(root.anchor):
        raise ValueError("اختر مجلد مشروع، مو القرص كله")
    count = 0
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for name in names:
            path = Path(base) / name
            suffix = path.suffix.lower() or (".env" if name.startswith(".env") else "")
            try:
                if suffix not in CODE or path.stat().st_size > MAX_SIZE:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            count += 1
            if count > MAX_FILES:
                return
            yield path.relative_to(root), suffix, text

def scan(folder, stopped=lambda: False):
    active, _ = rules()
    hits, total = {}, 0
    for rel, suffix, text in files(folder):
        if stopped():
            raise ValueError("أوقفت الفحص")
        total += 1
        if "tests" in rel.parts or "test" in rel.parts:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if len(line) > 600:
                continue  # minified files
            for r in active:
                if hostcheck.matches(r, {"ext": suffix, "line": line}):
                    hits.setdefault(r["id"], (r, []))[1].append(f"{rel.as_posix()}:{n}")
    order = hostcheck.ORDER
    return sorted(hits.values(), key=lambda x: order.index(x[0]["severity"])), total

def search(folder, word):
    if len(word.strip()) < 2:
        raise ValueError("اكتب كلمة من حرفين أو أكثر")
    return [f"{rel.as_posix()}:{n}: {line.strip()[:160]}" for rel, _, text in files(folder)
            for n, line in enumerate(text.splitlines(), 1) if word.lower() in line.lower()]

def libraries(folder):
    found = set()
    for rel, _, text in files(folder):
        if re.match(r"requirements.*\.(txt|lock)$", rel.name):
            found |= {("PyPI", m[1].lower(), m[2]) for m in re.finditer(r"(?m)^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([\w.+!-]+)", text)}
        elif rel.name == "package-lock.json":
            try:
                packages = json.loads(text).get("packages", {})
            except ValueError:
                continue
            found |= {("npm", k.rsplit("node_modules/", 1)[-1], v["version"]) for k, v in packages.items() if k and v.get("version")}
    return sorted(found)

def vulnerable(folder):
    """[(ecosystem, name, version, [ids])] from the public OSV database."""
    libs = libraries(folder)
    if not libs:
        raise ValueError("ما لقيت requirements.txt بإصدارات محددة ولا package-lock.json")
    out = []
    for start in range(0, len(libs), 500):
        chunk = libs[start:start + 500]
        body = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]}
        request = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=60) as r:
            results = json.load(r)["results"]
        out += [(e, n, v, [x["id"] for x in res["vulns"]]) for (e, n, v), res in zip(chunk, results) if res.get("vulns")]
    return out, len(libs)
