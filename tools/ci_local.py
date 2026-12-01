"""CI: run real scans against a local HTTP server started here."""
import http.server
import json
import subprocess
import sys
import threading

PAGE = (b'<html><head><title>CI</title><meta name="generator" content="WordPress 6.4">'
        b'<script src="/app.js"></script></head><body><a href="/about">a</a>'
        b'<form action="/login" method="post"><input name="user"></form></body></html>')


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        body = {"/": PAGE, "/about": b"<html>about</html>", "/robots.txt": b"User-agent: *\nDisallow: /admin/\n",
                "/app.js": b'fetch("/api/v1/items")'}.get(path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "application/javascript" if path.endswith(".js") else
                         "text/plain" if path.endswith(".txt") else "text/html")
        self.send_header("Server", "nginx/1.18.0")
        self.send_header("Set-Cookie", "PHPSESSID=x; path=/")
        self.end_headers()
        self.wfile.write(body or b"nope")


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{port}"


def run(*args):
    out = subprocess.run([sys.executable, "-m", "leak3rs", *args, "--json"], capture_output=True, text=True,
                         timeout=120)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


ports = run("ports", "127.0.0.1", "--ports", f"{port},1-50", "--banners")
assert any(p["port"] == port and "HTTP" in p["banner"] for p in ports), ports
tech = run("tech", url)
assert {"WordPress", "Nginx", "PHP"} <= {t["name"] for t in tech["technologies"]}, tech
crawl = run("crawl", url)
assert "/api/v1/items" in crawl["js_endpoints"] and crawl["forms"], crawl
robots = run("robots", url)
assert robots["disallow"] == ["/admin/"], robots
audit = run("audit", url)
assert audit["security"]["total"] == 7, audit
forms = run("forms", url)
assert forms["form_count"] == 1 and forms["forms"][0]["method"] == "post", forms
csp = run("csp", url)
assert "Content-Security-Policy header is missing" in csp["issues"], csp
exposure = run("exposure", url)
assert exposure["checked"] == 7 and all("content_length" in item or "error" in item for item in exposure["endpoints"]), exposure
dirs = run("dirs", url)
assert any(d["url"].endswith("robots.txt") for d in dirs), dirs
print("local scans ok on port", port)
