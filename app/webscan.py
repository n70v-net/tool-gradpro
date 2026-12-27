"""Web checks for sites the owner controls. Detection only: a few plain requests, slowly. No exploitation, guessing or load.
Rules live in rules/*.json; each carries a failing and a passing sample and is used only if both behave."""
import html.parser, http.client, ipaddress, json, re, secrets, shutil, socket, ssl, time, urllib.parse
from pathlib import Path

import paths
import vulndb

RULES, MINE = paths.APP / "rules", paths.DATA / "rules"  # shipped rules, and the ones the owner approved
PENDING = MINE / "pending"
SITES = paths.DATA / "sites.json"
VERIFY_PATH = "/.well-known/agent-team-verify.txt"
PAUSE = 0.6
MAX_PAGES, MAX_SCRIPTS, MAX_PROBES = 25, 15, 10
# links and forms whose name suggests they change something are never followed or probed
RISKY = re.compile(r"log.?out|sign.?out|delete|remove|destroy|drop|unsubscribe|reset|revoke|disable|pay|checkout|order|send|add|create|update|install|approve|خروج|حذف", re.I)
ORDER = {"حرجة": 0, "عالية": 1, "متوسطة": 2, "منخفضة": 3, "معلومة": 4}
EMPTY = {"status": 0, "headers": {}, "body": "", "cookies": []}

# ---------- page structure ----------
class Page(html.parser.HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.links, self.scripts, self.forms = [], [], []
        try: self.feed(text)
        except (AssertionError, ValueError): pass
    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "a" and a.get("href"): self.links.append(a["href"])
        elif tag == "script" and a.get("src"): self.scripts.append((a["src"], "integrity" in a))
        elif tag == "form": self.forms.append({"method": a.get("method", "").lower(), "action": a.get("action", ""), "inputs": []})
        elif tag in ("input", "textarea", "select") and self.forms:
            self.forms[-1]["inputs"].append((a.get("type", "text").lower(), a.get("name", ""), a.get("autocomplete", "").lower()))

def form_problem(kind, form, url):
    password = any(t == "password" for t, _, _ in form["inputs"])
    named = any(t == "password" and n for t, n, _ in form["inputs"])  # unnamed fields are never submitted
    if kind == "get_password": return named and form["method"] == "get"
    if kind == "password_no_method": return named and not form["method"]
    if kind == "post_no_token":
        return form["method"] == "post" and not any(t == "hidden" and re.search(r"csrf|xsrf|token|nonce", n, re.I) for t, n, _ in form["inputs"])
    if kind == "password_other_host":
        return password and urllib.parse.urlsplit(urllib.parse.urljoin(url, form["action"])).netloc != urllib.parse.urlsplit(url).netloc
    raise ValueError(f"unknown form check {kind}")

# ---------- rules ----------
def matches(check, r):
    t, h = check["type"], r.get("headers", {})
    rx = lambda text: re.search(check["regex"], text)
    url = r.get("url") or "https://site.test/"
    if t == "form": return any(form_problem(check["kind"], f, url) for f in Page(r.get("body", "")).forms)
    if t == "no_sri":
        here = urllib.parse.urlsplit(url).netloc
        return any(not sri and urllib.parse.urlsplit(urllib.parse.urljoin(url, src)).netloc != here for src, sri in Page(r.get("body", "")).scripts)
    if t == "cookie_page_cached": return bool(r.get("cookies")) and not re.search(r"no-store|private", h.get("cache-control", ""))
    if t == "cookie_regex": return any(rx(c) for c in r.get("cookies", []))
    if t == "reflected": return bool(r.get("canary")) and r["canary"] in r.get("body", "") and "html" in h.get("content-type", "html")
    if t == "status": return r.get("status") == check["code"]
    if t == "sourcemap": return r.get("status") == 200 and '"sources"' in r.get("body", "")
    if t == "dns_missing": return r.get("txt") is not None and not any(rx(x) for x in r["txt"])
    if t == "header_absent": return check["header"] not in h
    if t == "header_match": return bool(rx(h.get(check["header"], "")))
    if t == "frameable": return "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", "")
    if t == "cookie_missing": return any(check["flag"] not in [p.strip().split("=")[0].lower() for p in c.split(";")[1:]] for c in r.get("cookies", []))
    if t == "path": return r["status"] == 200 and bool(rx(r["body"]))
    if t == "path_missing": return not (r["status"] == 200 and rx(r["body"]))
    if t == "body_match": return bool(rx(r["body"]))
    if t == "methods": return bool(rx(h.get("allow", "")))
    if t == "cors_reflect": return h.get("access-control-allow-origin") == "https://scanner.invalid" and h.get("access-control-allow-credentials") == "true"
    if t == "no_https_redirect": return r["status"] != 0 and not (300 <= r["status"] < 400 and h.get("location", "").startswith("https://"))
    if t == "cert_days": return r.get("cert_days") is not None and r["cert_days"] < check["min"]
    if t == "old_tls": return bool(r.get("old_tls"))
    if t == "cert_invalid": return bool(r.get("cert_invalid"))
    raise ValueError(f"unknown check type {t}")

def test_rule(rule):
    """None when the rule is sound, else why not."""
    try:
        for key in ("id", "severity", "title", "why", "fix", "check", "test"):
            rule[key]
        if rule["severity"] not in ORDER: return "درجة الخطورة غير معروفة"
        if rule["check"]["type"] in ("path", "path_missing") and not re.fullmatch(r"/[\w./-]{1,100}", rule["check"]["path"]):
            return "المسار لازم يكون مسار بسيط يبدأ بـ / بدون استعلام"
        if rule["check"]["type"] == "path" and RISKY.search(rule["check"]["path"]):
            return "المسار اسمه يوحي أنه يغير شي، ما نطلبه"
        if not matches(rule["check"], {**EMPTY, **rule["test"]["bad"]}): return "ما مسكت العينة المصابة"
        if matches(rule["check"], {**EMPTY, **rule["test"]["good"]}): return "مسكت العينة السليمة (إنذار كاذب)"
    except (KeyError, ValueError, TypeError, re.error) as e:
        return f"ناقصة أو غلط: {e}"

def load():
    good, bad = [], []
    for f in sorted(RULES.glob("*.json")) + sorted(MINE.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8-sig"))
            for rule in data["rules"]:
                why = test_rule(rule)
                (bad if why else good).append((f.name, rule.get("id"), why) if why else {**rule, "agent": data["agent"]})
        except (ValueError, KeyError, TypeError) as e:
            bad.append((f.name, "-", f"الملف ما ينقرأ: {e}"))
    return good, bad

def approve(name):
    """Moves a checked file from rules/pending to rules."""
    f = PENDING / Path(name).name
    data = json.loads(f.read_text(encoding="utf-8-sig"))
    errors = [f"{r.get('id')}: {w}" for r in data["rules"] if (w := test_rule(r))]
    taken = {r["id"] for r in load()[0]}
    errors += [f"{r.get('id')}: الاسم id مستخدم" for r in data["rules"] if r.get("id") in taken]
    if errors or not data.get("agent"):
        raise ValueError("ما تتفعل: " + ("; ".join(errors) or "اسم العضو agent ناقص"))
    MINE.mkdir(parents=True, exist_ok=True)
    if (MINE / f.name).exists() or (RULES / f.name).exists():
        raise ValueError("فيه ملف بنفس الاسم مفعّل، غيّر اسم الملف")
    shutil.move(f, MINE / f.name)
    return len(data["rules"])

# ---------- imported read-only checks (data/nuclei-checks.json) ----------
NUCLEI = paths.APP / "data/nuclei-checks.json"

def nuclei_match(check, r):
    if r.get("status") != 200:
        return False
    head = "\n".join(f"{k}: {v}" for k, v in r.get("headers", {}).items())
    for g in check["groups"]:
        text = {"body": r.get("body", ""), "header": head, "all": head + "\n" + r.get("body", "")}[g["part"]]
        if g["part"] == "header" or g["nocase"]:
            text = text.lower()
        values = [v.lower() for v in g["values"]] if (g["part"] == "header" or g["nocase"]) and g["kind"] == "word" else g["values"]
        hits = (v in text if g["kind"] == "word" else re.search(v, text) is not None for v in values)
        if not (any(hits) if g["any"] else all(hits)):
            return False
    return True

def nuclei_checks():
    try: return json.loads(NUCLEI.read_text(encoding="utf-8"))["checks"]
    except FileNotFoundError: return []

# ---------- sites and ownership ----------
def sites():
    try: return json.loads(SITES.read_text())
    except FileNotFoundError: return {}

def save_sites(data):
    SITES.parent.mkdir(parents=True, exist_ok=True)
    SITES.write_text(json.dumps(data, indent=1))

def origin(url):
    u = urllib.parse.urlsplit(url.strip() if "://" in url else "https://" + url.strip())
    if u.scheme not in ("http", "https") or not u.hostname or u.username:
        raise ValueError("اكتب الرابط مثل https://example.com")
    return u.scheme, u.hostname.lower(), u.port or (443 if u.scheme == "https" else 80)

def key(o):
    return f"{o[0]}://{o[1]}:{o[2]}"

def addresses(host, port):
    try: return sorted({a[4][0] for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except OSError: raise ValueError(f"ما قدرت أوصل للعنوان {host}") from None

def is_local(ips):
    nets = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")]
    return all(any(ipaddress.ip_address(ip) in n for n in nets) for ip in ips)

class Conn(http.client.HTTPConnection):
    """Connects to the address that was checked, so a name cannot be re-pointed between the check and the request."""
    def __init__(self, ip, host, port, tls):
        super().__init__(host, port, timeout=10)
        self.ip, self.tls = ip, tls
    def connect(self):
        self.sock = socket.create_connection((self.ip, self.port), 10)
        if self.tls:
            self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=self.host)

def fetch(o, ip, path, method="GET", headers=None, tls=None, limit=600_000):
    scheme, host, port = o
    c = Conn(ip, host, port, scheme == "https" if tls is None else tls)
    try:
        c.request(method, path, headers={"User-Agent": "agent-team-scanner (owner check)", **(headers or {})})
        r = c.getresponse()
        head = {}
        for k, v in r.getheaders():
            head[k.lower()] = f"{head[k.lower()]}, {v}" if k.lower() in head else v
        return {"status": r.status, "headers": head, "body": r.read(limit).decode("utf-8", "replace"),
                "cookies": r.headers.get_all("set-cookie") or []}
    finally:
        c.close()

def add(url):
    o = origin(url); data = sites()
    local = is_local(addresses(o[1], o[2]))
    entry = data.get(key(o)) or {"token": "agent-team-" + secrets.token_hex(12), "verified": False, "local": local}
    entry["local"] = local; data[key(o)] = entry; save_sites(data)
    return o, entry

def txt_records(name):
    """TXT records through Cloudflare's public resolver, or None if it cannot be asked."""
    try:
        c = http.client.HTTPSConnection("cloudflare-dns.com", timeout=10)
        c.request("GET", "/dns-query?" + urllib.parse.urlencode({"name": name, "type": "TXT"}), headers={"Accept": "application/dns-json"})
        data = json.loads(c.getresponse().read(50_000))
        return [a.get("data", "").replace('" "', "").strip('"') for a in data.get("Answer", [])] if data.get("Status") in (0, 3) else None
    except (OSError, ValueError, http.client.HTTPException):
        return None

def proof(o, entry):
    """True if the owner put the token on the site or in DNS."""
    ips = addresses(o[1], o[2])
    try:
        r = fetch(o, ips[0], VERIFY_PATH)
        if r["status"] == 200 and entry["token"] in r["body"]:
            return True
    except (OSError, http.client.HTTPException):
        pass
    return any(entry["token"] in x for x in txt_records(f"_agent-team.{o[1]}") or [])

def verify(url, confirmed_local=False):
    o = origin(url); data = sites(); entry = data.get(key(o))
    if not entry:
        raise ValueError("أضف الموقع أولاً")
    if entry["local"]:
        if not confirmed_local:
            raise ValueError("هذا عنوان داخلي: أكد أنه جهازك أو عندك إذن صريح بفحصه")
    elif not proof(o, entry):
        raise ValueError(f"ما لقيت الرمز. ضعه في ملف {VERIFY_PATH} على الموقع، أو في سجل TXT باسم _agent-team.{o[1]}")
    entry["verified"] = True; save_sites(data)
    return o

# ---------- scan ----------
def tls_facts(o, ip):
    facts = {"cert_invalid": "", "cert_days": None, "old_tls": False}
    try:
        with socket.create_connection((ip, o[2]), 10) as s, ssl.create_default_context().wrap_socket(s, server_hostname=o[1]) as t:
            facts["cert_days"] = int((ssl.cert_time_to_seconds(t.getpeercert()["notAfter"]) - time.time()) // 86400)
    except ssl.SSLCertVerificationError as e:
        facts["cert_invalid"] = e.verify_message
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        with socket.create_connection((ip, o[2]), 10) as s, ctx.wrap_socket(s, server_hostname=o[1]):
            facts["old_tls"] = True
    except (OSError, ValueError):
        pass
    return facts

def same_origin(o, base, link):
    """The path (with query) if the link stays on the checked site, else None."""
    u = urllib.parse.urlsplit(urllib.parse.urljoin(base, link.strip()))
    try:
        if u.scheme not in ("http", "https") or origin(u.geturl()) != o:
            return None
    except ValueError:
        return None
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    return path if len(path) < 300 and path.isascii() and not any(c.isspace() for c in path) else None

def scan(url, stopped=lambda: False, progress=lambda text: None, deep=False, profile=None):
    """Returns (findings, notes, broken rules). A finding is (rule, [places])."""
    o = origin(url); entry = sites().get(key(o))
    if not entry or not entry["verified"]:
        raise ValueError("ما أفحص موقع قبل إثبات ملكيته: أضفه ثم اضغط «تحقق من الملكية»")
    ips = addresses(o[1], o[2])
    if entry["local"] != is_local(ips):
        raise ValueError("عنوان الموقع تغير من داخلي إلى خارجي أو العكس: أضفه وتحقق من جديد")
    if not entry["local"] and not proof(o, entry):
        raise ValueError("رمز الملكية ما عاد موجود")
    ip, base = ips[0], key(o) + "/"
    profile = {} if profile is None else profile  # what the site is made of, for the report
    seen_as = {k: set() for k in ("pages", "server", "cookies", "forms", "outside", "libraries")}
    rules, broken = load()
    by_type = {}
    for r in rules:
        by_type.setdefault(r["check"]["type"], []).append(r)
    found, notes, blocked, sent = {}, [], 0, 0
    def hit(rule, place):
        places = found.setdefault(rule["id"], (rule, []))[1]
        if place not in places:
            places.append(place)
    def run(types, response, place, only=None):
        for t in types:
            for rule in by_type.get(t, []):
                if (rule.get(only) if only else not rule.get("probe")) and matches(rule["check"], response):
                    hit(rule, place)
    def get(path="/", method="GET", headers=None, target=o, tls=None, limit=600_000):
        nonlocal sent, blocked
        if stopped():
            raise ValueError("أوقفت الفحص")
        time.sleep(PAUSE); sent += 1
        progress(f"طلب {sent}: {path}")
        try:
            r = fetch(target, ip, path, method, headers, tls, limit)
        except (OSError, http.client.HTTPException) as e:
            if sent == 1:
                raise ValueError(f"الموقع ما رد: {e}") from None
            return {**EMPTY, "url": base}
        blocked = blocked + 1 if r["status"] in (403, 429) else 0
        r["url"] = urllib.parse.urljoin(base, path)
        return r
    def done():
        profile.update({k: sorted(v) for k, v in seen_as.items()})
        out = sorted(found.values(), key=lambda x: ORDER[x[0]["severity"]])
        notes.append(f"أرسلت {sent} طلب إلى {key(o)} بفاصل {PAUSE} ثانية")
        return out, notes, broken
    def banned():
        return blocked >= 5

    facts = {**EMPTY}
    if o[0] == "https":
        facts.update(tls_facts(o, ip))
    if facts.get("cert_invalid"):
        run(["cert_invalid"], facts, facts["cert_invalid"])
        notes.append("وقفت: الشهادة غير صالحة فما أكملت")
        return done()
    run(["cert_days", "old_tls"], facts, key(o))
    if not entry["local"] and not re.fullmatch(r"[\d.]+", o[1]) and ":" not in o[1]:
        domain = o[1].removeprefix("www.")
        for rule in by_type.get("dns_missing", []):
            name = rule["check"]["name"].replace("{domain}", domain)
            if matches(rule["check"], {**EMPTY, "txt": txt_records(name)}):
                hit(rule, name)

    # pages: the start page, then links on the same site (read only)
    start = urllib.parse.urlsplit(url if "://" in url else "https://" + url).path or "/"
    queue, seen, pages, scripts, params = [start], {start}, 0, {}, {}
    while queue and pages < MAX_PAGES and not banned():
        where = queue.pop(0)
        page = get(where)
        pages += 1
        if 300 <= page["status"] < 400:
            target = same_origin(o, page["url"], page["headers"].get("location", ""))
            if target and target not in seen:
                seen.add(target); queue.insert(0, target)
            elif not target and pages == 1:
                notes.append(f"الصفحة الرئيسية تحوّل إلى عنوان آخر ({page['headers'].get('location')}): أضفه وافحصه لحاله")
        kind = page["headers"].get("content-type", "")
        seen_as["pages"].add(f"{page['status']} {where}")
        seen_as["server"].update(f"{h}: {page['headers'][h]}" for h in ("server", "x-powered-by") if h in page["headers"])
        seen_as["cookies"].update(c.split("=", 1)[0] for c in page.get("cookies", []))
        run(["cookie_missing", "cookie_regex"], page, where)
        if "html" not in kind:
            run(["body_match"], page, where, only="any_type")
            continue
        run(["header_absent", "header_match", "frameable", "cookie_page_cached", "body_match", "form", "no_sri"], page, where)
        doc = Page(page["body"])
        for form in doc.forms:
            names = ", ".join(n for _, n, _ in form["inputs"] if n)
            if names: seen_as["forms"].add(f"{(form['method'] or 'get').upper()} {form['action'] or where} ({names})")
        for link in [src for src, _ in doc.scripts] + doc.links:
            host = urllib.parse.urlsplit(urllib.parse.urljoin(page["url"], link)).hostname
            if host and host != o[1]: seen_as["outside"].add(host)
        for src, _ in doc.scripts:
            path = same_origin(o, page["url"], src)
            if path: scripts.setdefault(path, where)
        for link in doc.links:
            path = same_origin(o, page["url"], link)
            if not path or RISKY.search(path):
                continue
            clean, _, query = path.partition("?")
            for name in urllib.parse.parse_qs(query):
                params.setdefault((clean, name), where)
            if clean not in seen and not re.search(r"\.(png|jpe?g|gif|svg|webp|ico|css|js|pdf|zip|gz|mp4|woff2?)$", clean, re.I):
                seen.add(clean); queue.append(clean)
        for form in doc.forms:
            path = same_origin(o, page["url"], form["action"] or where)
            if form["method"] in ("", "get") and path and not RISKY.search(path) and not any(t == "password" for t, _, _ in form["inputs"]):
                for t, name, _ in form["inputs"]:
                    if name and t in ("text", "search"):
                        params.setdefault((path.partition("?")[0], name), where)
    notes.append(f"فحصت {pages} صفحة" + (f" (وقفت عند الحد {MAX_PAGES})" if queue else ""))

    # script files: known vulnerable libraries, leaked keys, source maps
    for path, seen_on in list(scripts.items())[:MAX_SCRIPTS]:
        if banned(): break
        js = get(path, limit=2_000_000)
        if js["status"] != 200: continue
        run(["body_match"], js, path, only="scripts")
        for lib, version, vulns in vulndb.detect(path.partition("?")[0], js["body"]):
            seen_as["libraries"].add(f"{lib} {version}")
            ids = sorted({i for v in vulns for i in (v["identifiers"].get("CVE") or [v["identifiers"].get("githubID", "")]) if i})
            worst = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة"}
            severity = min((worst.get(v.get("severity"), "متوسطة") for v in vulns), key=ORDER.get)
            summaries = sorted({v["identifiers"].get("summary", "") for v in vulns} - {""})
            hit({"id": f"lib:{lib}:{version}", "agent": "مراجع المكتبات", "severity": severity,
                 "title": f"مكتبة {lib} {version} فيها ثغرات معروفة", "why": " | ".join(summaries[:4]),
                 "fix": f"حدّثها إلى {max((v['below'] for v in vulns), key=vulndb.vkey)} أو أحدث.", "ref": " ".join(ids[:8])}, path)
        maps = re.findall(r"//[#@] sourceMappingURL=(?!data:)(\S+)", js["body"][-500:])
        target = same_origin(o, js["url"], maps[-1]) if maps else None
        if target:
            run(["sourcemap"], get(target), target)
    if scripts:
        notes.append(f"فحصت {min(len(scripts), MAX_SCRIPTS)} ملف سكربت من {len(scripts)}")

    home = get(start)
    if o[0] == "https" and o[2] == 443:
        plain = get(start, target=("http", o[1], 80), tls=False)
        run(["no_https_redirect"], plain, "http://" + o[1])
    elif o[0] == "http" and not entry["local"]:
        run(["no_https_redirect"], home, key(o))
    run(["methods"], get(start, "OPTIONS"), start)
    run(["cors_reflect"], get(start, headers={"Origin": "https://scanner.invalid"}), start)
    run(["header_match"], get(start, headers={"Origin": "null"}), start, only="null_origin")

    # harmless marker in parameters the site itself links to: is it written back without escaping?
    for (path, name), seen_on in list(params.items())[:MAX_PROBES]:
        if banned(): break
        mark = secrets.token_hex(4)
        canary = f'agt{mark}<x"\'>'
        response = get(f"{path}?{urllib.parse.urlencode({name: canary})}")
        response["canary"] = canary
        run(["reflected", "status"], response, f"{path}?{name}=")
        run(["body_match"], response, f"{path}?{name}=", only="probe")
    if params:
        notes.append(f"جربت علامة غير ضارة في {min(len(params), MAX_PROBES)} خانة بحث/رابط")

    # well known files last: a site with its own intrusion detection may ban the scanner here
    for r in rules:
        if r["check"]["type"] not in ("path", "path_missing"):
            continue
        if banned():
            notes.append("وقفت الفحص: الموقع بدأ يرفض الطلبات (غالباً حمايته حظرتك مؤقتاً)، فالنتيجة ناقصة")
            break
        path = r["check"]["path"]
        if matches(r["check"], get(path)):
            hit(r, path)  # the file's content is never shown or stored
    if deep:  # one request per path, shared by all imported checks that look there
        by_path = {}
        for c in nuclei_checks():
            for p in c["paths"]:
                by_path.setdefault(p, []).append(c)
        total = len(by_path)
        for n, (path, checks) in enumerate(sorted(by_path.items()), 1):
            if banned():
                notes.append(f"وقف الفحص العميق بعد {n} من {total}: الموقع بدأ يرفض الطلبات")
                break
            answer = get(path)
            for c in checks:
                if nuclei_match(c, answer):
                    hit({"id": "n:" + c["id"], "agent": "قوالب nuclei", "severity": c["severity"], "title": c["name"],
                         "why": c["about"] or "صفحة أو ملف مكشوف للعامة.", "fix": "تأكد أنه مقصود. إذا لا: احذفه أو قيّد الوصول له.",
                         "ref": f"{c['cwe']} {c['source']}".strip()}, path)
        else:
            notes.append(f"الفحص العميق: {total} مسار من قوالب nuclei")
    return done()
