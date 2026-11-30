"""Directory discovery — leak3rs.core.dirb with wordlist choice, extensions and
soft-404 filtering."""
from urllib.parse import urlparse

from rich.text import Text

from ...core import DIRS, dirb, parse_target
from ...modules import webaudit, wordlists
from .. import theme
from ..prompts import ask, choose
from .base import (Outcome, Screen, advanced_step, ask_step, console, fmt_duration, fmt_size,
                   found_line, indent, options_menu, report_outcome, result_table,
                   run_tracked, status_style, to_url, validate_url)

LISTS = [
    (1, "Quick", f"{len(DIRS)} common paths"),
    (2, "Extended", f"{len(wordlists.DIRS_EXTENDED)} paths incl. backups, configs, .git, .env"),
    (3, "Custom", "a file with one path per line"),
]


def _path(url):
    parsed = urlparse(url)
    return (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")


def build_paths(list_no, custom=None, extensions=""):
    base = {1: DIRS, 2: wordlists.DIRS_EXTENDED}.get(list_no) or wordlists.load_wordlist(custom)
    return wordlists.with_extensions(base, extensions.split(",") if extensions else [])


def scan(url, paths, threads, timeout):
    return run_tracked(
        "Checking paths", len(paths),
        lambda progress: dirb(url, paths, threads, timeout, log=lambda _l: None, progress=progress),
        lambda item: found_line(Text.assemble((str(item["code"]), status_style(item["code"])),
                                              ("  ", ""), (_path(item["url"]), "strong")),
                                style=status_style(item["code"])),
    )


def run_dirs(url, paths, threads, timeout):
    baseline = webaudit.soft_404_baseline(url, timeout)
    if baseline and baseline["code"] in (200, 301, 302, 401, 403):
        theme.warn(f"Unknown paths answer {baseline['code']} ({baseline['size']} B): "
                   "responses that look the same are filtered as catch-all.")
    run = scan(url, paths, threads, timeout)
    if not report_outcome(run, "paths"):
        return Outcome.from_run(run)
    found = run.value if run.value is not None else run.items

    def catch_all(item):
        if not baseline or item["code"] != baseline["code"]:
            return False
        return abs(item["size"] - baseline["size"]) <= max(32, baseline["size"] * 0.05)
    kept = [i for i in found if not catch_all(i)]
    filtered = len(found) - len(kept)
    if not kept:
        theme.warn(f"None of the {len(paths)} paths returned an interesting status."
                   + (f" ({filtered} catch-all responses filtered.)" if filtered else ""))
        return Outcome.from_run(run, {"url": url, "checked": len(paths), "found": []}, "0 paths")
    compact = theme.tier() == "compact"
    table = result_table(("STATUS", {"no_wrap": True}),
                         ("SIZE", {"style": "muted", "justify": "right", "no_wrap": True}),
                         ("PATH" if compact else "URL", {"style": "strong", "overflow": "fold"}))
    for item in sorted(kept, key=lambda i: (i["code"], i["url"])):
        table.add_row(Text(str(item["code"]), style=status_style(item["code"])),
                      fmt_size(item["size"]), _path(item["url"]) if compact else item["url"])
    console.print()
    console.print(indent(table))
    console.print()
    if not run.cancelled:
        theme.ok(f"{len(kept)} of {len(paths)} paths responded in {fmt_duration(run.elapsed)}"
                 + (f"  ·  {filtered} catch-all filtered" if filtered else ""))
    sensitive = [i for i in kept if any(k in i["url"] for k in (".git", ".env", ".sql", "backup", ".zip",
                                                                  "phpinfo", "config", "actuator", ".htpasswd"))
                 and i["code"] == 200]
    if sensitive:
        theme.error(f"{len(sensitive)} sensitive-looking file(s) answered 200 — review them.")
    return Outcome.from_run(run, {"url": url, "checked": len(paths), "found": kept,
                                  "catch_all_filtered": filtered}, f"{len(kept)} paths")


class DirScreen(Screen):
    key = "7"
    title = "DIRECTORY DISCOVERY"
    menu_label = "Directory Discovery"
    description = "Check common paths, backups and exposed files; reports HTTP status codes."

    def steps(self):
        s = self.settings

        def list_step(state):
            console.print()
            options_menu(LISTS)
            state["list"] = int(choose("Wordlist", ["1", "2", "3"], default=str(state.get("list", 2))))
            if state["list"] == 3:
                state["wordlist"] = ask("Wordlist file path", default=state.get("wordlist"),
                                        validate=lambda v: (wordlists.load_wordlist(v), v)[1])

        def ext_step(state):
            def check(v):
                v = v.strip()
                if v.lower() in ("", "none", "-"):
                    return ""
                exts = [e.strip().lstrip(".") for e in v.split(",")]
                if not all(e.isalnum() for e in exts):
                    raise ValueError("Extensions look like php,bak,txt")
                return ",".join(exts)
            state["ext"] = ask("Extensions to add (e.g. php,bak — Enter for none)",
                               default=state.get("ext", "none"), validate=check)

        return [
            ask_step("target", "Target URL", validate_url),
            list_step,
            ext_step,
            advanced_step([
                ("timeout", "Timeout (s)", lambda: s["http_timeout"], 0.5, 60.0, float),
                ("threads", "Threads", lambda: min(s["threads"], 50), 1, 50, int),
            ]),
        ]

    def summary(self, state):
        paths = build_paths(state["list"], state.get("wordlist"), state["ext"])
        name = {1: "Quick", 2: "Extended"}.get(state["list"], state.get("wordlist", ""))
        return [
            ("URL", parse_target(to_url(state["target"]), require_url=True).geturl()),
            ("Wordlist", f"{name} → {len(paths)} requests"),
            ("Extensions", state["ext"] or "none"),
            ("Timeout", f"{state['timeout']}s per request"),
            ("Threads", str(state["threads"])),
        ]

    def execute(self, state):
        paths = build_paths(state["list"], state.get("wordlist"), state["ext"])
        return run_dirs(to_url(state["target"]), paths, state["threads"], state["timeout"])
