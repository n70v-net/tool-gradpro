"""Looks for signs of compromise on the owner's own Windows computer. It only reads: host/collect.ps1 takes the
snapshot, the rules in rules-host/ judge it here. Nothing is deleted, stopped or sent anywhere."""
import hashlib, ipaddress, json, os, re, secrets, urllib.request
from pathlib import Path

import paths

RULES, HOST, DATA = paths.APP / "rules-host", paths.APP / "host", paths.DATA / "data"
STATE = paths.DATA / "state"
C2 = DATA / "c2-ips.json"
C2_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"  # botnet C2 addresses, CC0
ORDER = ["حرجة", "عالية", "متوسطة", "منخفضة", "معلومة"]
SECRET = re.compile(r"(?i)((password|passwd|pwd|token|secret|apikey|api_key)[=:\s]+)(\S+)")

def matches(rule, row):
    hit = lambda conditions: (re.search(rx, str(row.get(field, ""))) for field, rx in conditions.items())
    return all(hit(rule["match"])) and not (rule.get("unless") and all(hit(rule["unless"])))

def load():
    good, bad = [], []
    for f in sorted(RULES.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8-sig"))
            for rule in data["rules"]:
                if rule["severity"] in ORDER and matches(rule, rule["test"]["bad"]) and not matches(rule, rule["test"]["good"]):
                    good.append({**rule, "agent": data["agent"]})
                else:
                    bad.append(f"{f.name}: {rule.get('id')} فشل اختباره")
        except (ValueError, KeyError, TypeError, re.error) as e:
            bad.append(f"{f.name}: ما ينقرأ ({e})")
    return good, bad

def public(address):
    try: return ipaddress.ip_address(address).is_global
    except ValueError: return False

def analyse(facts):
    """[(rule, [rows])] sorted by severity, plus notes."""
    rules, broken = load()
    found = []
    for rule in rules:
        rows = [r for r in facts.get(rule["table"], []) if matches(rule, r)]
        if rule["table"] == "connections" and "Established" in rule["match"].get("state", ""):
            rows = [r for r in rows if public(r.get("remote", ""))]
        if rows:
            found.append((rule, rows))
    notes = []
    if C2.exists():
        bad = {x["ip_address"] for x in json.loads(C2.read_text())}
        rows = [r for r in facts.get("connections", []) if r.get("remote") in bad]
        rows += [r for r in facts.get("repeats", []) if r.get("remote", "").rsplit(":", 1)[0] in bad]
        if rows:
            found.append(({"id": "c2-known", "severity": "حرجة", "agent": "قوائم المؤشرات", "title": "اتصال بعنوان مسجل كخادم تحكم (C2)",
                           "why": "العنوان موجود في قائمة Feodo Tracker.", "fix": "افصل النت فوراً، افحص بـ Defender Offline، وغيّر كلمات المرور من جهاز ثاني.", "ref": "abuse.ch"}, rows))
        notes.append(f"قارنت الاتصالات بـ {len(bad)} عنوان تحكم معروف")
    else:
        notes.append("ما نزلت قائمة عناوين التحكم المعروفة (زر «حدّث قائمة C2»)")
    if not facts.get("admin"):
        notes.append("الفحص كان بدون صلاحية مدير: بعض العمليات واستثناءات Defender ما تنقرأ. للفحص الكامل استخدم زر «فحص كمدير».")
    notes.append("«ما طلع شي» ما يعني أن الجهاز نظيف: البرمجيات المخفية في النواة أو المتقدمة ما تكشفها هذي الطريقة.")
    found.sort(key=lambda x: ORDER.index(x[0]["severity"]))
    return found, notes + broken

def describe(row):
    keys = ("name", "process", "kind", "key", "value", "command", "path", "remote", "rport", "lport", "parent", "samples", "signed")
    text = " | ".join(f"{k}={row[k]}" for k in keys if row.get(k) not in (None, "", 0))
    return SECRET.sub(r"\1***", text)[:400]

# ---------- running the PowerShell helpers ----------
def read(path):
    """Loads a snapshot and removes it: it lists what runs on the computer, the report keeps only what was flagged."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    path.unlink()
    return data

def powershell():
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / r"System32\WindowsPowerShell\v1.0\powershell.exe"
    if not paths.WINDOWS or not exe.exists():
        raise ValueError("ما لقيت PowerShell. فحص الجهاز يحتاج ويندوز 10 أو 11")
    return str(exe)

def quoted(text):
    return "'" + str(text).replace("'", "''") + "'"

def script_command(script, args, admin):
    """The command for one of our own scripts. With admin, Windows shows its usual approval box first."""
    base = [powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned"]
    if not admin:
        return base + ["-File", str(HOST / script), *map(str, args)]
    line = " ".join(f'"{a}"' for a in [*base[1:], "-File", HOST / script, *args])
    start = (f"$ErrorActionPreference='Stop'; $p = Start-Process -FilePath {quoted(base[0])} -ArgumentList {quoted(line)} "
             "-Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode")
    return [base[0], "-NoProfile", "-NonInteractive", "-Command", start]

def collect(run, admin=False):
    STATE.mkdir(parents=True, exist_ok=True)
    facts = STATE / "host-facts.json"
    facts.unlink(missing_ok=True)
    code, text = run(script_command("collect.ps1", ["-Out", facts], admin), 900)
    if code or not facts.exists():
        raise ValueError(("ما وافقت على صلاحية المدير، أو " if admin else "") + "ما قدرت أقرأ الجهاز\n" + text[-800:])
    return read(facts)

def clean(run, plan, admin=False):
    """Runs confirmed steps (or undo/purge); returns {"steps": [...], "quarantine": [...]}."""
    STATE.mkdir(parents=True, exist_ok=True)
    plan_file, result = STATE / "clean-plan.json", STATE / "clean-result.json"
    data = json.dumps(plan, ensure_ascii=False).encode()
    plan_file.write_bytes(data)
    result.unlink(missing_ok=True)
    store = Path(os.environ.get("LOCALAPPDATA", paths.DATA)) / "AgentTeamQuarantine"
    # the hash travels on the command line, so the file cannot be swapped while Windows is asking for approval
    args = ["-Plan", plan_file, "-Result", result, "-Store", store, "-PlanSha256", hashlib.sha256(data).hexdigest()]
    code, text = run(script_command("clean.ps1", args, admin), 900)
    if code or not result.exists():
        raise ValueError("ما تنفذ التنظيف\n" + text[-800:])
    return read(result)

def practice(run, remove=False):
    code, text = run(script_command("practice.ps1", ["-Remove"] if remove else [], False), 120)
    if code:
        raise ValueError(text[-600:])

def update_c2():
    with urllib.request.urlopen(C2_URL, timeout=30) as r:
        data = json.loads(r.read(5_000_000))
    clean = [{"ip_address": str(ipaddress.ip_address(x["ip_address"]))} for x in data]
    DATA.mkdir(parents=True, exist_ok=True)
    C2.write_text(json.dumps(clean))
    return len(clean)

# ---------- cleanup: only what a rule flagged, only after the owner confirms ----------
ACTIONS_FILE = STATE / "host-actions.json"
KEEP = re.compile(r"(?i)^[A-Z]:\\(Windows\\(?!Temp\\)|Program Files|Users\\[^\\]+\\(Documents|Desktop|Pictures|Videos|Music|OneDrive))")

def movable(path, signed):
    return bool(re.match(r"[A-Za-z]:\\", path)) and not KEEP.match(path) and signed != "signed" and ".." not in path

def proposals(found):
    """Cleanup steps offered for the flagged rows. Anything else stays a manual instruction."""
    steps, seen = [], set()
    def add(label, **step):
        key = json.dumps(step, sort_keys=True)
        if key not in seen:
            seen.add(key)
            steps.append({"n": len(steps) + 1, "id": secrets.token_hex(6), "label": label, **step})
    for rule, rows in found:
        if rule["severity"] == "معلومة":
            continue
        for row in rows[:30]:
            kind, path, signed = row.get("kind"), row.get("path", ""), row.get("signed", "")
            table = rule.get("table")
            if table == "autoruns" and signed != "signed":
                name = row.get("name", "")
                if kind == "run": add(f"احذف من بدء التشغيل: {name} (ينحفظ للاسترجاع)", action="run", name=name)
                elif kind == "task" and not name.startswith("\\Microsoft\\"): add(f"عطّل المهمة المجدولة: {name}", action="task", name=name)
                elif kind == "service": add(f"أوقف وعطّل الخدمة: {name}", action="service", name=name)
                if movable(path, signed): add(f"احجر الملف: {path}", action="quarantine", path=path)
            elif table == "processes" and row.get("pid") and path and signed != "signed" and not path.lower().startswith("c:\\windows\\"):
                add(f"أوقف العملية: {row.get('name')} ({row['pid']})", action="process", pid=row["pid"], path=path)
                if movable(path, signed): add(f"احجر الملف: {path}", action="quarantine", path=path)
            elif table in ("connections", "repeats", "files") and movable(path, signed):
                add(f"احجر الملف: {path}", action="quarantine", path=path)
            elif table == "system" and row.get("key") in ("proxy.user", "proxy.pac"):
                add("أطفئ الوسيط (Proxy) واحفظ إعداده", action="proxy")
            elif table == "system" and row.get("key") == "hosts.entry":
                add(f"عطّل سطر hosts: {row['value']}", action="hosts", line=row["value"])
    STATE.mkdir(parents=True, exist_ok=True)
    ACTIONS_FILE.write_text(json.dumps(steps, ensure_ascii=False), encoding="utf-8")
    return steps

def file_steps(results):
    """Quarantine steps for files the owner asked to inspect. Windows and Program Files stay protected."""
    steps = [{"n": n, "id": secrets.token_hex(6), "label": f"احجر الملف: {path}", "action": "quarantine", "path": str(path), "picked": True}
             for n, path in enumerate([p for p, _, v, _ in results if v in ("خطير", "مشبوه")][:50], 1)]
    STATE.mkdir(parents=True, exist_ok=True)
    ACTIONS_FILE.write_text(json.dumps(steps, ensure_ascii=False), encoding="utf-8")
    return steps

def chosen(text):
    """The steps the owner picked by number from the last scan."""
    try: steps = json.loads(ACTIONS_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError: raise ValueError("افحص الجهاز أولاً") from None
    numbers = {int(x) for x in re.findall(r"\d+", text)}
    picked = [s for s in steps if s["n"] in numbers]
    if not picked:
        raise ValueError("اكتب أرقام الخطوات من آخر فحص، مثل: 1 3")
    return picked

