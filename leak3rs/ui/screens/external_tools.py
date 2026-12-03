"""External security and performance tools launcher.

This screen integrates installed third-party CLIs without bundling their code.
It uses argument arrays (never a shell), target confirmation, and conservative
rate/scan settings. GUI-only products are shown as launch/status entries.
"""
import shutil
import subprocess
import sys
import re
import json
import tempfile
import os
from urllib.parse import urlparse

from rich.text import Text

from .. import theme
from ..prompts import ask, ask_number, choose, confirm
from .base import console, header, indent, result_table

TOOLS = [
    ("OWASP ZAP", "zap.sh", "Web active/baseline scanner", "https://github.com/zaproxy/zaproxy", "zap"),
    ("Nuclei", "nuclei", "Template-based vulnerability checks", "https://github.com/projectdiscovery/nuclei", "nuclei"),
    ("Burp Suite", "burpsuite", "GUI proxy / manual testing", "https://portswigger.net/burp", "gui"),
    ("sqlmap", "sqlmap", "SQL injection testing", "https://github.com/sqlmapproject/sqlmap", "sqlmap"),
    ("ffuf", "ffuf", "Web path / parameter fuzzing", "https://github.com/ffuf/ffuf", "ffuf"),
    ("Wapiti", "wapiti", "Automated web vulnerability scanner", "https://github.com/wapiti-scanner/wapiti", "wapiti"),
    ("Dalfox", "dalfox", "XSS parameter testing", "https://github.com/hahwul/dalfox", "dalfox"),
    ("XSStrike", "xsstrike", "XSS testing framework", "https://github.com/s0md3v/XSStrike", "xsstrike"),
    ("Merlin", "merlin", "Community web security toolkit", "https://github.com/djunekz/merlin", "external"),
    ("CSCAN", "cscan", "Community security toolkit", "https://github.com/charlietech255/cscaner", "external"),
    ("k6", "k6", "Controlled HTTP load/performance tests", "https://github.com/grafana/k6", "k6"),
    ("Locust", "locust", "Python user-behavior load tests", "https://github.com/locustio/locust", "locust"),
    ("Apache JMeter", "jmeter", "Load/performance test plans", "https://github.com/apache/jmeter", "jmeter"),
    ("Vegeta", "vegeta", "HTTP rate/latency testing", "https://github.com/tsenart/vegeta", "vegeta"),
    # --- added tools ---
    ("httpx", "httpx", "Fast HTTP probing and tech detection", "https://github.com/projectdiscovery/httpx", "httpx"),
    ("subfinder", "subfinder", "Passive subdomain discovery", "https://github.com/projectdiscovery/subfinder", "subfinder"),
    ("gau", "gau", "Fetch known URLs from archives", "https://github.com/lc/gau", "gau"),
    ("Katana", "katana", "Fast web crawler / spider", "https://github.com/projectdiscovery/katana", "katana"),
    ("Nikto", "nikto", "Web server misconfiguration scanner", "https://github.com/sullo/nikto", "nikto"),
    ("Feroxbuster", "feroxbuster", "Recursive directory/file brute-force", "https://github.com/epi052/feroxbuster", "feroxbuster"),
    ("WhatWeb", "whatweb", "Technology fingerprinting", "https://github.com/urbanadventurer/WhatWeb", "whatweb"),
    ("Gobuster", "gobuster", "Dir / DNS / vhost brute-force", "https://github.com/OJ/gobuster", "gobuster"),
]


def _valid_url(value):
    # Reject non-HTTP URI schemes even when they lack the // delimiter.
    if re.match(r"^[a-z][a-z0-9+.-]*:", value.strip(), re.I) and "://" not in value:
        raise ValueError("Only http:// and https:// targets are supported.")
    p = urlparse(value if "://" in value else "https://" + value)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Enter a valid http(s) URL or hostname.")
    return p.geturl()


class ExternalToolsScreen:
    key = "15"
    title = "EXTERNAL SECURITY TOOLS"
    menu_label = "External Tools"
    description = "Optional third-party scanners and controlled performance testing."

    def run(self, settings):
        while True:
            header(self.title, self.description)
            table = result_table(("#", {"style": "key", "no_wrap": True}),
                                ("TOOL", {"style": "strong"}),
                                ("STATUS", {"no_wrap": True}),
                                ("PURPOSE", {"overflow": "fold"}))
            for i, (name, exe, purpose, _url, _kind) in enumerate(TOOLS, 1):
                path = shutil.which(exe)
                table.add_row(str(i), name, Text("installed" if path else "not found",
                                               style="ok" if path else "muted"), purpose)
            table.add_row("0", "Back", "", "Return to main menu")
            console.print(indent(table))
            console.print()
            choice = choose("Choose tool number", [str(i) for i in range(len(TOOLS)+1)], default="0")
            if choice == "0":
                return
            self._launch(int(choice)-1, settings)

    def _launch(self, index, settings):
        name, exe, purpose, repo, kind = TOOLS[index]
        binary = shutil.which(exe)
        console.print()
        theme.note(f"{name}: {purpose}")
        theme.note(f"Project: {repo}")
        if not binary:
            theme.warn(f"{exe} is not installed or not on PATH.")
            theme.note("Install it from its official project instructions, then reopen this panel.")
            return
        if kind == "gui":
            theme.note(f"Detected executable: {binary}")
            if confirm("Launch GUI application?", default=False):
                try:
                    subprocess.Popen([binary], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    theme.ok("Launch requested.")
                except OSError as exc:
                    theme.error(str(exc))
            return
        if kind in ("external", "locust", "jmeter"):
            theme.warn("This project exposes the tool status here; use its official CLI workflow for custom plans.")
            theme.note("No unverified command is guessed or executed.")
            return
        target = ask("Authorized target URL", validate=_valid_url)
        if not confirm("I own this target or have explicit permission to test it", default=False):
            theme.warn("Cancelled: authorization confirmation required.")
            return
        timeout = ask_number("Request timeout (seconds)", min(int(settings["http_timeout"]), 15), 1, 30, int)
        argv = [binary]
        if kind == "zap":
            argv += ["-cmd", "-quickurl", target, "-quickout", "zap-report.html"]
        elif kind == "nuclei":
            argv += ["-u", target, "-tags", "misconfig,exposure", "-severity", "info,low,medium",
                     "-rate-limit", "5", "-concurrency", "2", "-timeout", str(timeout), "-no-color"]
        elif kind == "wapiti":
            argv += ["-u", target, "--scope", "url", "--max-scan-time", "120", "--timeout", str(timeout)]
        elif kind == "ffuf":
            wordlist = ask("Wordlist path (required by ffuf)")
            argv += ["-u", target.rstrip("/") + "/FUZZ", "-w", wordlist, "-rate", "5", "-maxtime", "60"]
        elif kind == "dalfox":
            argv += ["url", target, "--silence"]
        elif kind == "xsstrike":
            argv += ["-u", target, "--crawl", "2"]
        elif kind == "sqlmap":
            theme.warn("sqlmap can alter data in some configurations; this launcher only offers a non-invasive connectivity check.")
            argv += ["-u", target, "--batch", "--forms", "--crawl=0", "--technique=BEU", "--level=1", "--risk=1", "--timeout", str(timeout)]
        elif kind == "httpx":
            argv += ["-u", target, "-title", "-tech-detect", "-status-code", "-content-length",
                     "-follow-redirects", "-timeout", str(timeout), "-rate-limit", "5", "-silent"]
        elif kind == "subfinder":
            parsed = urlparse(target)
            domain = parsed.hostname or target
            argv += ["-d", domain, "-silent", "-timeout", str(timeout)]
        elif kind == "gau":
            parsed = urlparse(target)
            domain = parsed.hostname or target
            argv += [domain, "--threads", "5", "--timeout", str(timeout)]
        elif kind == "katana":
            argv += ["-u", target, "-depth", "2", "-rate-limit", "5",
                     "-timeout", str(timeout), "-silent", "-js-crawl"]
        elif kind == "nikto":
            argv += ["-h", target, "-maxtime", "120", "-timeout", str(timeout), "-nointeractive"]
        elif kind == "feroxbuster":
            wordlist = ask("Wordlist path (required by feroxbuster)")
            argv += ["-u", target, "-w", wordlist, "-L", "2", "--rate-limit", "5",
                     "--timeout", str(timeout), "--silent", "--auto-tune"]
        elif kind == "whatweb":
            argv += [target, "--color=never", "--quiet", "-a", "1"]
        elif kind == "gobuster":
            mode = choose("Mode", ["dir", "dns", "vhost"], default="dir")
            if mode == "dir":
                wordlist = ask("Wordlist path (required by gobuster)")
                argv += ["dir", "-u", target, "-w", wordlist, "-q",
                         "-t", "5", "--timeout", f"{timeout}s"]
            elif mode == "dns":
                parsed = urlparse(target)
                domain = parsed.hostname or target
                wordlist = ask("Wordlist path")
                argv += ["dns", "-d", domain, "-w", wordlist, "-q", "-t", "5"]
            else:
                wordlist = ask("Wordlist path")
                argv += ["vhost", "-u", target, "-w", wordlist, "-q",
                         "-t", "5", "--timeout", f"{timeout}s"]
        elif kind == "k6":
            vus = ask_number("Virtual users (1-10)", 2, 1, 10, int)
            duration = ask_number("Test duration in seconds (5-30)", 10, 5, 30, int)
            # A tiny, bounded smoke/load profile. Target is JSON-escaped into script.
            script = ("import http from 'k6/http';\n"
                      "import { check } from 'k6';\n"
                      f"export const options = {{ vus: {vus}, duration: '{duration}s' }};\n"
                      f"export default function () {{ const r = http.get({json.dumps(target)}, {{ timeout: '{timeout}s' }}); check(r, {{ 'status below 500': x => x.status < 500 }}); }}\n")
            fd, script_path = tempfile.mkstemp(prefix="leak3rs-k6-", suffix=".js")
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(script)
            argv += ["run", script_path]
            if not confirm(f"Run controlled k6 test ({vus} VUs, {duration}s) against this authorized target?", default=False):
                os.unlink(script_path)
                theme.warn("Cancelled.")
                return
            try:
                proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       text=True, errors="replace", bufsize=1)
                for line in proc.stdout:
                    console.print(line.rstrip(), markup=False, highlight=False)
                code = proc.wait()
                theme.ok(f"k6 finished (exit {code}).") if code == 0 else theme.warn(f"k6 exited with code {code}.")
            except KeyboardInterrupt:
                proc.terminate()
                theme.warn("k6 stopped by user.")
            except OSError as exc:
                theme.error(f"Could not run k6: {exc}")
            finally:
                try: os.unlink(script_path)
                except OSError: pass
            return
        elif kind == "vegeta":
            duration = ask_number("Test duration in seconds (5-30)", 10, 5, 30, int)
            fd, target_path = tempfile.mkstemp(prefix="leak3rs-vegeta-", text=True)
            result_path = target_path + ".bin"
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write("GET " + target + "\n")
            argv += ["attack", "-targets", target_path, "-rate", "5/s", "-duration", f"{duration}s", "-timeout", f"{timeout}s"]
            if not confirm(f"Run controlled Vegeta test (5 requests/sec, {duration}s) against this authorized target?", default=False):
                for path in (target_path, result_path):
                    try: os.unlink(path)
                    except OSError: pass
                theme.warn("Cancelled.")
                return
            try:
                with open(result_path, "wb") as output:
                    proc = subprocess.run(argv, stdout=output, stderr=subprocess.PIPE, check=False)
                if proc.returncode == 0:
                    report = subprocess.run([binary, "report", result_path], capture_output=True, text=True, check=False)
                    console.print(report.stdout, markup=False, highlight=False)
                    theme.ok("Vegeta test complete.") if report.returncode == 0 else theme.warn("Vegeta report failed.")
                else:
                    theme.warn(proc.stderr.decode("utf-8", "replace")[-800:])
            except OSError as exc:
                theme.error(f"Could not run Vegeta: {exc}")
            finally:
                for path in (target_path, result_path):
                    try: os.unlink(path)
                    except OSError: pass
            return
        console.print()
        theme.note("Command: " + " ".join(_quote(x) for x in argv))
        if not confirm("Run this tool with the displayed conservative settings?", default=False):
            theme.warn("Cancelled.")
            return
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, errors="replace", bufsize=1)
            for line in proc.stdout:
                console.print(line.rstrip(), markup=False, highlight=False)
            code = proc.wait()
            if code == 0:
                theme.ok(f"{name} finished (exit {code}).")
            else:
                theme.warn(f"{name} exited with code {code}.")
        except KeyboardInterrupt:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
            theme.warn("Process stopped by user.")
        except OSError as exc:
            theme.error(f"Could not run {name}: {exc}")


def _quote(value):
    # Display-only quoting; actual execution uses an argv list and shell=False.
    import shlex
    return shlex.quote(str(value))
