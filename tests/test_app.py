"""Run with the Python that ships in the program: python -X utf8 -m unittest discover -s tests -v
The Windows-only tests use a temporary folder; they read the machine but change nothing outside that folder."""
import hashlib, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

TMP = Path(tempfile.mkdtemp())
os.environ["FAHS_DATA"], os.environ["FAHS_REPORTS"] = str(TMP / "data"), str(TMP / "reports")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
import advisor, hostcheck, malware, paths, projscan, server, vulndb, webscan  # noqa: E402,E401
WINDOWS = sys.platform == "win32"

class Rules(unittest.TestCase):
    def test_every_rule_passes_its_own_samples(self):
        for name, load in (("web", webscan.load), ("host", hostcheck.load), ("files", malware.rules), ("code", projscan.rules)):
            good, bad = load()
            self.assertTrue(good, name)
            self.assertEqual(bad, [], name)

    def test_every_button_has_an_action(self):
        import re
        page = (paths.APP / "page.html").read_text(encoding="utf-8")
        for action in re.findall(r'data-a="(\w+)"', page):
            self.assertIn(action, server.ACTIONS)
        self.assertEqual(server.act("rules")[0]["ok"], True)

    def test_library_database(self):
        self.assertTrue(vulndb.detect("/jquery-1.12.4.min.js", ""))

class Scanning(unittest.TestCase):
    def test_practice_site(self):
        out = server.act("practiceweb")
        titles = " ".join(p["title"] for p in out)
        for expected in (".env", "git", "jquery", "XSS"):
            self.assertIn(expected, titles)

    def test_unverified_site_is_refused(self):
        webscan.add("http://127.0.0.1:9")
        with self.assertRaises(ValueError):
            webscan.scan("http://127.0.0.1:9")

    def test_practice_file_is_flagged(self):
        server.act("practicefile")
        results, total, _ = malware.scan(str(paths.DATA / "practice"))
        self.assertEqual((total, results[0][2]), (1, "خطير"))

    def test_project_scan(self):
        (TMP / "proj").mkdir()
        (TMP / "proj/a.py").write_text("import os\nos.system(cmd)\n")
        found, total = projscan.scan(str(TMP / "proj"))
        self.assertEqual((total, found[0][0]["id"]), (1, "shell-true"))

    def test_cleanup_never_offers_documents(self):
        self.assertFalse(hostcheck.movable(r"C:\Users\a\Documents\x.exe", "unsigned"))
        self.assertFalse(hostcheck.movable(r"C:\Windows\System32\x.exe", "unsigned"))

@unittest.skipUnless(WINDOWS, "needs Windows")
class OnWindows(unittest.TestCase):
    def test_reads_this_computer(self):
        facts = hostcheck.collect(server.run)
        for table in ("autoruns", "processes", "connections", "system"):
            self.assertGreater(len(facts[table]), 0, table)
        self.assertIn("signed", {p["signed"] for p in facts["processes"]})  # signatures really get checked
        hostcheck.analyse(facts)

    def test_quarantine_restore_and_changed_plan(self):
        sample = TMP / "sample.cmd"
        sample.write_text("@rem test")
        os.environ["LOCALAPPDATA"] = str(TMP / "local")
        step = {"id": "0123456789ab", "action": "quarantine", "label": "t", "path": str(sample), "picked": True}
        done = hostcheck.clean(server.run, [step])
        self.assertTrue(done["steps"][0]["ok"], done)
        self.assertFalse(sample.exists())
        undone = hostcheck.clean(server.run, [{"id": step["id"], "action": "undo"}])
        self.assertTrue(undone["steps"][0]["ok"], undone)
        self.assertTrue(sample.exists())
        plan = TMP / "plan.json"
        plan.write_text("[]")
        code, _ = server.run(hostcheck.script_command("clean.ps1", ["-Plan", plan, "-Store", TMP / "q", "-PlanSha256", hashlib.sha256(b"x").hexdigest()], False))
        self.assertNotEqual(code, 0)

    def test_key_is_encrypted(self):
        advisor.add({"provider": "openai", "model": "m", "key": "sk-test-value"})
        self.assertNotIn("sk-test-value", advisor.CONF.read_text())
        self.assertEqual(advisor.dpapi(__import__("base64").b64decode(advisor.config()["key"]), False), b"sk-test-value")

if __name__ == "__main__":
    unittest.main()
