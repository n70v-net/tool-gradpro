"""A deliberately weak web site on this computer only, so the scanner can be seen working. All its secrets are fake."""
import contextlib, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOME = """<!doctype html><title>practice</title><!-- TODO password is practice -->
<a href="/search?q=hello">search</a> <a href="/login">login</a> <a href="/logout">logout</a>
<script src="/js/jquery-1.12.4.min.js"></script><script src="https://cdn.invalid/lib.js"></script>"""
PAGES = {"/": ("text/html", HOME), "/login": ("text/html", '<form method="get"><input type="password" name="p"></form>'),
         "/js/jquery-1.12.4.min.js": ("application/javascript", "/*! jQuery v1.12.4 */"),
         "/.env": ("text/plain", "DB_PASSWORD=not-a-real-password\n"), "/.git/HEAD": ("text/plain", "ref: refs/heads/main\n")}
visited = []

class Weak(BaseHTTPRequestHandler):
    server_version, sys_version = "Apache/2.4.49", ""

    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        visited.append(u.path)
        kind, body = PAGES.get(u.path, ("text/html", ""))
        if u.path == "/search":
            body = "results for " + parse_qs(u.query).get("q", [""])[0]
        data = body.encode()
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", kind); self.send_header("Content-Length", str(len(data)))
        if u.path == "/":
            self.send_header("Set-Cookie", "sid=practice; Path=/"); self.send_header("X-Powered-By", "PHP/7.4.3")
        self.end_headers(); self.wfile.write(data)

@contextlib.contextmanager
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Weak)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown(); server.server_close()
