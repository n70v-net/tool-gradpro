"""The program behind the window: a page served to this computer only, and the actions behind its buttons.
Run by the launcher with --child; it stops when the window closes."""
import html, json, os, re, secrets, subprocess, sys, threading, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402
import advisor, hostcheck, malware, practice, projscan, report, vulndb, webscan  # noqa: E402,E401

VERSION = "1.0.0"
STATE = paths.DATA / "state"
running = {"proc": None, "stop": False, "progress": ""}
busy = threading.Lock()
NO_WINDOW = 0x08000000 if paths.WINDOWS else 0

def part(title, ok, body="", **extra):
    return {"title": title, "ok": ok, "body": body.strip()[-12000:], **extra}

def run(cmd, timeout=900):
    """One command without a console window; the stop button ends it."""
    if running["stop"]:
        return 130, "أوقفتها أنت"
    # started from PowerShell 7, the inherited module path hides Windows PowerShell's own commands; let it build its own
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    try:
        proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
    except OSError as e:
        return 127, str(e)
    running["proc"] = proc
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill(); out, _ = proc.communicate()
    finally:
        running["proc"] = None
    return proc.returncode, out.decode("utf-8", "replace")[-20000:]

# ---------- web sites ----------
def site_add(_, text=""):
    o, entry = webscan.add(text)
    if entry["local"]:
        how = "عنوان داخلي. اضغط «تحقق من الملكية» وأكد أنه جهازك أو عندك إذن."
    else:
        how = (f"أثبت أنه موقعك بوحدة من الطريقتين ثم اضغط «تحقق من الملكية»:\n1) ملف {webscan.VERIFY_PATH} محتواه السطر تحت\n"
               f"2) سجل DNS نوع TXT باسم _agent-team.{o[1]} قيمته السطر تحت")
    return [part(f"أضفت {webscan.key(o)}", True, how + "\n\n" + entry["token"])]

def site_verify(_, text=""):
    o = webscan.verify(text, confirmed_local=True)
    return [part(f"تم التحقق: {webscan.key(o)}", True, "تقدر تفحصه الآن.")]

SEVERITIES = list(webscan.ORDER)
NOT_COVERED = ("ما انفحص: الصفحات اللي خلف تسجيل الدخول، صلاحيات المستخدمين ومنطق الموقع، اختبارات الاختراق الفعلية، "
               "والمنافذ والخدمات الثانية على الخادم. «ما طلع شي» ما يعني أن الموقع آمن.")

def site_deep(_, text=""):
    return site_scan(_, text, deep=True)

def compare(target, found, deep):
    """What is new and what disappeared since the last scan of the same site and depth."""
    history = STATE / "scans.json"
    try: old = json.loads(history.read_text(encoding="utf-8"))
    except FileNotFoundError: old = {}
    key = f"{webscan.key(webscan.origin(target))} {'deep' if deep else 'normal'}"
    now = {r["id"]: r["title"] for r, _ in found}
    before = old.get(key)
    old[key] = now
    STATE.mkdir(parents=True, exist_ok=True)
    history.write_text(json.dumps(old, ensure_ascii=False), encoding="utf-8")
    if before is None:
        return None
    new = [f"+ جديد: {now[i]}" for i in now if i not in before]
    gone = [f"- اختفى: {before[i]}" for i in before if i not in now]
    return part("مقارنة بالفحص السابق", not new, "\n".join(new + gone) or "نفس النتائج بدون تغيير")

def describe_site(profile):
    names = {"pages": "الصفحات", "server": "الخادم", "libraries": "مكتبات فيها ثغرات", "forms": "النماذج", "cookies": "الكوكيز", "outside": "مواقع خارجية مرتبطة"}
    return part("ملف تعريف الموقع", True, "\n".join(f"{label}:\n" + "\n".join("  " + x for x in profile[k][:30]) for k, label in names.items() if profile.get(k)))

def site_scan(_, text="", deep=False):
    profile = {}
    found, notes, broken = webscan.scan(text, stopped=lambda: running["stop"], progress=lambda t: running.update(progress=t), deep=deep, profile=profile)
    out = []
    for r, places in found:
        where = "، ".join(places[:6]) + (f" (و{len(places) - 6} غيرها)" if len(places) > 6 else "")
        ref = f"\nالمرجع: {r['ref']}" if r.get("ref") else ""
        out.append(part(r["title"], False, f"المكان: {where}\nليش: {r['why']}\nالإصلاح: {r['fix']}\nالعضو: {r['agent']}{ref}", severity=r["severity"]))
    counts = [[s, n, i] for i, s in enumerate(SEVERITIES) if (n := sum(r["severity"] == s for r, _ in found))]
    head = part(f"طلع {len(found)} ملاحظة" if found else "ما طلع شي من القواعد المفعّلة", not found, "\n".join(notes + [NOT_COVERED]), counts=counts)
    if broken:
        out.append(part("قواعد متعطلة", False, "\n".join(f"{f} {i}: {w}" for f, i, w in broken)))
    changes = compare(text, found, deep)
    if changes:
        out.insert(0, changes)
    out.append(describe_site(profile))
    saved = report.save("web", text, [head, *out])
    return [head, *out, part("حفظت التقرير على جهازك", True, str(saved))]

# ---------- this computer (Windows) ----------
def host_report(facts):
    found, notes = hostcheck.analyse(facts)
    out = []
    for rule, rows in found:
        listed = "\n".join("• " + hostcheck.describe(r) for r in rows[:15]) + (f"\n… و{len(rows) - 15} غيرها" if len(rows) > 15 else "")
        out.append(part(rule["title"], False, f"ليش: {rule['why']}\nوش تسوي: {rule['fix']}\nالمرجع: {rule['ref']}\n{listed}", severity=rule["severity"]))
    counts = [[s, n, i] for i, s in enumerate(SEVERITIES) if (n := sum(r["severity"] == s for r, _ in found))]
    head = part(f"طلع {len(found)} نوع ملاحظة للمراجعة" if found else "ما طلع شي من قواعد الجهاز", not found, "\n".join(notes), counts=counts)
    saved = report.save("host", "فحص الجهاز", [head, *out])
    steps = hostcheck.proposals(found)
    if steps:
        out.insert(0, part(f"خطوات تنظيف جاهزة: {len(steps)}", True, "\n".join(f"{s['n']}. {s['label']}" for s in steps)
                           + "\n\nاقرأ الملاحظات تحت أولاً. بعدين اكتب الأرقام اللي تبيها في خانة التنظيف. ما يتنفذ شي من نفسه."))
    return [head, *out, part("حفظت التقرير على جهازك", True, str(saved))]

def steps_report(result):
    names = {"quarantine": "حجر", "run": "بدء تشغيل", "task": "مهمة", "service": "خدمة", "process": "عملية", "proxy": "وسيط", "hosts": "hosts", "undo": "استرجاع", "purge": "حذف نهائي"}
    steps = result["steps"]
    out = [part(f"نجح {sum(x['ok'] for x in steps)} من {len(steps)}", all(x["ok"] for x in steps),
                "\n".join(f"{'✓' if x['ok'] else '✗'} {names.get(x['action'], x['action'])} {x['id']} {x['error']}" for x in steps)
                + ("\n\nاللي ما نجح ممكن يحتاج صلاحية مدير: اضغط «نفّذ كمدير»." if not all(x["ok"] for x in steps) else "\n\nاضغط «افحص الجهاز» مرة ثانية للتأكد."))]
    return out + quarantine_list(result["quarantine"])

def quarantine_list(items):
    body = "\n".join(f"{x['id']}  {x['label']}  ({x['time']})" for x in items) or "فاضي"
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / "quarantine.json").write_text(json.dumps(items, ensure_ascii=False), encoding="utf-8")
    return [part("المحجور والمعطّل (اكتب الرمز لاسترجاعه أو حذفه نهائياً)", True, body)]

def clean_apply(_, text=""):
    return steps_report(hostcheck.clean(run, hostcheck.chosen(text)))

def clean_admin(_, text=""):
    return steps_report(hostcheck.clean(run, hostcheck.chosen(text), admin=True))

def by_code(action, text):
    codes = re.findall(r"\b[0-9a-f]{12}\b", text)
    if not codes:
        raise ValueError("اكتب رمز البند من قائمة المحجور")
    return steps_report(hostcheck.clean(run, [{"action": action, "id": c} for c in codes]))

def clean_undo(_, text=""):
    return by_code("undo", text)

def clean_purge(_, text=""):
    return by_code("purge", text)

def clean_list(_, text=""):
    try: return quarantine_list(json.loads((STATE / "quarantine.json").read_text(encoding="utf-8")))
    except FileNotFoundError: return quarantine_list([])

# ---------- practice: harmless targets to watch the tool work ----------
def practice_host(_, text=""):
    hostcheck.practice(run)
    return [part("زرعت عينات تدريب غير ضارة", True, "ملف نصي اسمه invoice.pdf.exe وملف cmd فاضي في بدء التشغيل.\nاضغط «افحص الجهاز»، جرب التنظيف عليها، ثم «أزل عينات التدريب».")]

def practice_remove(_, text=""):
    hostcheck.practice(run, remove=True)
    return [part("أزلت عينات التدريب", True)]

def practice_web(_, text=""):
    with practice.site() as url:
        webscan.add(url); webscan.verify(url, confirmed_local=True)
        try:
            return site_scan(_, url)
        finally:
            data = webscan.sites(); data.pop(webscan.key(webscan.origin(url)), None); webscan.save_sites(data)



def host_scan(_, text=""):
    running["progress"] = "أقرأ الجهاز (قراءة فقط)، ياخذ دقيقتين تقريباً"
    return host_report(hostcheck.collect(run))

def host_admin(_, text=""):
    running["progress"] = "وافق على نافذة ويندوز، بعدها أقرأ الجهاز بصلاحية مدير"
    return host_report(hostcheck.collect(run, admin=True))

def c2_update(_, text=""):
    return [part(f"حدّثت قائمة خوادم التحكم المعروفة: {hostcheck.update_c2()} عنوان", True)]

def rules_list(_, text=""):
    good, broken = webscan.load()
    agents = {}
    for r in good:
        agents.setdefault(r["agent"], []).append(f"[{r['severity']}] {r['title']}")
    out = [part(f"{len(good)} قاعدة مفعّلة، و{len(vulndb.cves(vulndb.current()))} ثغرة مكتبات JavaScript", True)]
    for f in sorted(webscan.PENDING.glob("*.json")):
        out.append(part(f"تنتظر موافقتك: {f.name}", False, f.read_text(encoding="utf-8-sig")[:4000], code=True))
    out += [part("قاعدة متعطلة", False, f"{f} {i}: {w}") for f, i, w in broken]
    return out + [part(f"{a} ({len(v)})", True, "\n".join(v)) for a, v in agents.items()]

def rules_approve(_, text=""):
    return [part(f"تفعلت {webscan.approve(text.strip())} قاعدة", True)]

def db_check(_, text=""):
    new = vulndb.update()
    return [part(f"فيه {len(new)} ثغرة جديدة" if new else "ما فيه جديد", True, "\n".join(new) + ("\n\nاضغط «اعتمد الجديد» إذا تبيها." if new else ""))]

def db_apply(_, text=""):
    return [part(f"اعتمدت القائمة الجديدة: {vulndb.approve()} ثغرة", True, "القديمة محفوظة في data/jsrepository.previous.json")]

# ---------- optional AI helper ----------
def ai_rule(_, text=""):
    name, errors, data = advisor.suggest_rule(text)
    how = "اختبارها فشل: " + "؛ ".join(errors) if errors else f"عدت اختبارها. اقرأها، وإذا عجبتك فعّلها باسم {name} من «القواعد والتعلم»."
    return [part(f"اقتراح الموديل: {name}", not errors, how), part("نص القاعدة", True, json.dumps(data, ensure_ascii=False, indent=1), code=True)]

def ai_explain(_, text=""):
    last = report.latest("web")  # host reports name files and accounts on this computer and are never sent
    if not last:
        raise ValueError("ما فيه تقرير موقع، افحص موقع أولاً")
    lines = last.read_text(encoding="utf-8").split("\n")
    title = lines[0][2:].strip()
    host = webscan.origin(title)[1] if title else ""
    body = "\n".join(x for x in lines[1:] if not x.startswith("حفظت"))
    return [part("شرح الموديل (رأي مساعد، تأكد منه)", True, advisor.about_report(body.replace(host, "SITE") if host else body, text))]


# ---------- files (antivirus style) ----------
def file_scan(_, text=""):
    progress = lambda t: running.update(progress=t)
    results, total, known = malware.scan(text, stopped=lambda: running["stop"], progress=progress)
    out = []
    for path, sha, verdict, found in results[:80]:
        lines = "\n".join(f"• [{f['severity']}] {f['title']}: {f['why']}\n  {f['fix']} {f['ref']}" for f in found[:8])
        out.append(part(f"{verdict}: {path.name}", False, f"{path}\nSHA-256: {sha}\nللتأكد: https://www.virustotal.com/gui/file/{sha}\n{lines}",
                        severity={"خطير": "حرجة", "مشبوه": "عالية"}.get(verdict, "متوسطة")))
    progress("أطلب من Defender يفحص نفس المكان")
    second = malware.defender(run, text)
    notes = [f"قرأت {total} ملف. الملفات ما تشتغلت وما انرسلت لأي مكان.",
             f"قارنت البصمات بـ {known} برمجية معروفة." if known else "ما نزلت قائمة البصمات الخبيثة (زر «حدّث البصمات»).",
             "«ما طلع شي» ما يعني أن الملف سليم."]
    if second:
        out.insert(0, part("رأي Microsoft Defender", second[0], second[1]))
    head = part(f"{len(results)} ملف يحتاج انتباه" if results else "ما طلع شي من قواعد الملفات", not results, "\n".join(notes))
    steps = hostcheck.file_steps(results)
    if steps:
        out.insert(0, part(f"ملفات جاهزة للحجر: {len(steps)}", True, "\n".join(f"{s['n']}. {s['path']}" for s in steps)
                           + "\n\nاكتب الأرقام في خانة «احجر» تحت. الحجر ينسترجع."))
    saved = report.save("files", text, [head, *out])
    return [head, *out, part("حفظت التقرير على جهازك", True, str(saved))]

def hashes_update(_, text=""):
    new, total = malware.update_hashes()
    return [part(f"حدّثت البصمات: {new} جديدة، المجموع {total}", True)]

def practice_file(_, text=""):
    folder = paths.DATA / "practice"
    folder.mkdir(exist_ok=True)
    (folder / "invoice.pdf.exe").write_text("FAREEQ-FAHS-PRACTICE-SAMPLE (plain text, harmless)", encoding="utf-8")
    return [part("سويت عينة تدريب غير ضارة", True, "افحص هذا المجلد في خانة الملفات:\n" + str(folder))]

# ---------- projects ----------
def project_scan(_, text=""):
    found, total = projscan.scan(text, stopped=lambda: running["stop"])
    out = [part(r["title"], False, f"ليش: {r['why']}\nالإصلاح: {r['fix']}\nالمرجع: {r['ref']}\n" + "\n".join(where[:30]), severity=r["severity"]) for r, where in found]
    head = part(f"طلع {len(found)} نوع ملاحظة في {total} ملف" if found else f"ما طلع شي من قواعد الكود ({total} ملف)", not found,
                "قراءة فقط، ما تغير شي. النتائج «للمراجعة» وليست كلها أخطاء.")
    saved = report.save("project", text, [head, *out])
    return [head, *out, part("حفظت التقرير على جهازك", True, str(saved))]

def project_libs(_, text=""):
    found, total = projscan.vulnerable(text)
    body = "\n".join(f"{n} {v} ({e}): {' '.join(ids[:6])}" for e, n, v, ids in found)
    return [part(f"{len(found)} مكتبة فيها ثغرات من {total}" if found else f"ما فيه ثغرات معروفة في {total} مكتبة", not found, body)]

def project_search(_, text=""):
    folder, _, word = text.partition("\n")
    found = projscan.search(folder, word)
    return [part(f"«{word}»: {len(found)} سطر", bool(found), "\n".join(found[:100]))]

def browse(_, text=""):
    """The normal Windows folder chooser."""
    script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; "
              "$d=New-Object Windows.Forms.FolderBrowserDialog; $f=New-Object Windows.Forms.Form -Property @{TopMost=$true}; if($d.ShowDialog($f) -eq 'OK'){$d.SelectedPath}")
    code, out = run([hostcheck.powershell(), "-NoProfile", "-STA", "-Command", script], 600)
    return [part("اخترت المجلد" if out.strip() else "ما اخترت شي", True, out.strip(), path=out.strip())]

def open_reports(_, text=""):
    paths.REPORTS.mkdir(parents=True, exist_ok=True)
    if paths.WINDOWS:
        os.startfile(paths.REPORTS)
    return [part("مجلد التقارير", True, str(paths.REPORTS))]

ACTIONS = {"add": site_add, "verify": site_verify, "scan": site_scan, "deep": site_deep, "practiceweb": practice_web,
           "host": host_scan, "hostadmin": host_admin, "c2": c2_update, "planthost": practice_host, "unplant": practice_remove,
           "clean": clean_apply, "cleanadmin": clean_admin, "quarantine": clean_list, "restore": clean_undo, "purge": clean_purge,
           "files": file_scan, "hashes": hashes_update, "practicefile": practice_file,
           "project": project_scan, "libs": project_libs, "search": project_search, "browse": browse, "openreports": open_reports,
           "rules": rules_list, "approve": rules_approve, "dbcheck": db_check, "dbapply": db_apply, "airule": ai_rule, "aiexplain": ai_explain}

def act(name, text=""):
    if name not in ACTIONS:
        return [part("طلب غير معروف", False)]
    if not busy.acquire(blocking=False):
        return [part("فيه عملية شغالة", False, "انتظرها أو اضغط «إيقاف»")]
    try:
        running["stop"] = False; running["progress"] = ""
        return ACTIONS[name](None, text[:20000])
    except ValueError as e:
        return [part(str(e), False)]
    except OSError as e:
        return [part("ما قدرت أتصل أو أقرأ", False, str(e))]
    except Exception as e:
        return [part("صار خطأ في البرنامج نفسه", False, repr(e))]
    finally:
        busy.release()

def stop():
    running["stop"] = True
    proc = running["proc"]
    if proc:
        proc.kill()

def ai_settings(body):
    try:
        if body.get("op") == "forget":
            advisor.forget(); message = "فصلت الموديل"
        else:
            advisor.add({k: str(body.get(k, "")) for k in ("provider", "base_url", "kind", "model", "key")}); message = "حفظت الموديل"
        ok = True
    except (ValueError, OSError) as e:
        ok, message = False, str(e)
    return {"ok": ok, "message": message, "model": advisor.status()}

ASSETS = {"logo.svg": ("data/logo.svg", "image/svg+xml"), "readex-arabic.woff2": ("data/fonts/readex-arabic.woff2", "font/woff2"),
          "readex-latin.woff2": ("data/fonts/readex-latin.woff2", "font/woff2"),
          "guide.json": ("data/guide.json", "application/json")}

def serve():
    token = secrets.token_urlsafe(24)

    class Page(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, body, kind):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(code); self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Frame-Options", "DENY"); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(data)

        def local(self):  # refuses other sites that point a name at this computer
            return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

        def do_GET(self):
            if self.local() and self.path.startswith("/asset/") and self.path[7:] in ASSETS:
                file, kind = ASSETS[self.path[7:]]
                return self.send(200, (paths.APP / file).read_bytes(), kind)
            if not self.local() or self.path != f"/{token}":
                return self.send(404, "not found", "text/plain")
            page = (paths.APP / "page.html").read_text(encoding="utf-8")
            self.send(200, page.replace("__TOKEN__", token).replace("__MODEL__", html.escape(advisor.status())), "text/html")

        def do_POST(self):
            if not self.local() or not secrets.compare_digest(self.headers.get("X-Token", ""), token):
                return self.send(403, "[]", "application/json")
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 100_000)) or b"{}")
            if self.path == "/stop":
                stop(); return self.send(200, "[]", "application/json")
            if self.path == "/status":
                return self.send(200, json.dumps({"text": running["progress"]}, ensure_ascii=False), "application/json")
            if self.path == "/ai":
                return self.send(200, json.dumps(ai_settings(body), ensure_ascii=False), "application/json")
            self.send(200, json.dumps(act(body.get("action"), str(body.get("text", ""))), ensure_ascii=False), "application/json")

    server = ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("FAHS_PORT", "0"))), Page)
    url = f"http://127.0.0.1:{server.server_port}/{token}"
    print(url, flush=True)
    if "--child" in sys.argv:  # the launcher holds our input open; when the window closes we stop
        def watch():
            sys.stdin.buffer.read()
            stop(); server.shutdown()
        threading.Thread(target=watch, daemon=True).start()
    else:
        webbrowser.open(url)
    server.serve_forever()

if __name__ == "__main__":
    serve()
