"""Known vulnerabilities of JavaScript libraries, from the public retire.js list (Apache-2.0, data/LICENSE-retire.js.txt).
`update` only downloads and compares; the new list is used after the owner approves it."""
import json, re, urllib.request

import paths

SHIPPED = paths.APP / "data/jsrepository.json"
DATA = paths.DATA / "data"
DB, NEW = DATA / "jsrepository.json", DATA / "jsrepository.new.json"

def current():
    return DB if DB.exists() else SHIPPED
URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository.json"
VERSION = r"[0-9][0-9.a-z_\-]*"
_cache = {}

def compiled(path=None):
    path = path or current()
    stamp = (path, path.stat().st_mtime)
    if stamp not in _cache:
        data, out = json.loads(path.read_text(encoding="utf-8")), []
        for lib, entry in data.items():
            if lib == "retire-example":
                continue
            ex = entry.get("extractors", {})
            rx = {}
            for kind in ("uri", "filename", "filecontent"):
                rx[kind] = []
                for pattern in ex.get(kind, []):
                    try: rx[kind].append(re.compile(pattern.replace("§§version§§", VERSION)))
                    except re.error: pass
            out.append((lib, rx, entry.get("vulnerabilities", [])))
        _cache.clear(); _cache[stamp] = out
    return _cache[stamp]

def vkey(v):
    parts = [(1, int(p), "") if p.isdigit() else (0, 0, p) for p in re.split(r"[.\-]", v)]
    return parts + [(1, 0, "")] * (8 - len(parts))

def affected(version, vuln):
    return ("below" in vuln and vkey(version) < vkey(vuln["below"])
            and ("atOrAbove" not in vuln or vkey(version) >= vkey(vuln["atOrAbove"]))
            and version not in vuln.get("excludes", []))

def detect(url_path, content, path=None):
    """[(library, version, [vulnerability])] for one script file."""
    name, found = url_path.rsplit("/", 1)[-1], []
    for lib, rx, vulns in compiled(path):
        texts = [("uri", url_path), ("filename", name), ("filecontent", content)]
        version = next((m.group(1) for kind, text in texts for r in rx[kind]
                        if (m := (r.fullmatch(text) if kind == "filename" else r.search(text))) and m.groups() and m.group(1)), None)
        if version:
            version = re.sub(r"[.\-]?min$", "", version)
            hit = [v for v in vulns if affected(version, v)]
            if hit:
                found.append((lib, version, hit))
    return found

def cves(path):
    out = set()
    for entry in json.loads(path.read_text(encoding="utf-8")).values():
        for v in entry.get("vulnerabilities", []):
            ids = v.get("identifiers", {})
            out.update(ids.get("CVE") or [ids.get("githubID") or ids.get("summary", "?")])
    return out

def update():
    with urllib.request.urlopen(URL, timeout=30) as r:
        raw = r.read(8_000_000)
    DATA.mkdir(parents=True, exist_ok=True)
    NEW.write_bytes(raw)
    if len(json.loads(raw)) < 50 or not detect("/jquery-1.12.4.js", "", NEW):
        NEW.unlink()
        raise ValueError("الملف المنزل ناقص أو ما يشتغل، ما غيرت شي")
    return sorted(cves(NEW) - cves(current()))

def approve():
    if not NEW.exists():
        raise ValueError("ما فيه قاعدة جديدة تنتظر")
    if DB.exists():
        DB.replace(DATA / "jsrepository.previous.json")
    NEW.replace(DB)
    return len(cves(DB))
