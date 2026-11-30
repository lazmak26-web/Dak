"""Web screens: headers & security audit, technology, WAF/CDN, crawler, robots."""
from rich.text import Text

from ...core import parse_target
from ...modules import crawler, fingerprint, robots, webaudit
from .. import theme
from .base import (Outcome, Screen, advanced_step, ask_step, check_mark, console, fmt_duration,
                   found_line, indent, kv_panel, report_outcome, result_table, run_single,
                   run_tracked, show_list, status_style, to_url, validate_url, yes_no_step)


def _url_summary(state, extra=()):
    rows = [("URL", parse_target(to_url(state["target"]), require_url=True).geturl())]
    rows += list(extra)
    if "timeout" in state:
        rows.append(("Timeout", f"{state['timeout']}s"))
    return rows


def _cancelled(run):
    if run.cancelled:
        console.print()
        theme.warn("Request cancelled.")
        return True
    return False


class _UrlScreen(Screen):
    extra_steps = ()

    def steps(self):
        s = self.settings
        return [ask_step("target", "Target URL", validate_url), *self.extra_steps,
                advanced_step([("timeout", "Timeout (s)", lambda: s["http_timeout"], 0.5, 60.0, float)])]

    def summary(self, state):
        return _url_summary(state)


# ── Headers & security ───────────────────────────────────────────────────────

def run_audit(url, timeout, show_raw=True):
    run = run_single(f"Auditing {url}", lambda: webaudit.audit(url, timeout))
    if _cancelled(run) or not report_outcome(run, "") or not run.value:
        return Outcome.from_run(run)
    a = run.value
    sec = a["security"]
    rows = [("Status", Text(str(a["status"]), style=status_style(a["status"]))),
            ("Final URL", a["final_url"]),
            ("HTTPS", Text("yes", style="ok") if a["https"] else Text("no — traffic is not encrypted", style="err"))]
    if a["redirects_to_https"]:
        rows.append(("Redirect", Text("HTTP → HTTPS", style="ok")))
    score_style = "ok" if sec["score"] >= sec["total"] - 1 else ("warn" if sec["score"] >= 3 else "err")
    rows.append(("Security headers", Text(f"{sec['score']} / {sec['total']}", style=score_style)))
    console.print(kv_panel("RESPONSE", rows))

    compact = theme.tier() == "compact"
    table = result_table(("", {"no_wrap": True}),
                         ("HEADER", {"style": "strong", "no_wrap": not compact, "overflow": "fold"}),
                         ("VALUE / WHY IT MATTERS", {"overflow": "fold"}))
    for h in sec["headers"]:
        detail = Text(h["value"][:120], style="accent") if h["present"] else Text(h["why"], style="muted")
        table.add_row(check_mark(h["present"]), h["header"], detail)
    console.print()
    console.print(indent(table))
    for leak in sec["leaks"]:
        theme.warn(f"Version disclosed — {leak['header']}: {leak['value']}")
    if a["cookies"]:
        ctable = result_table(("COOKIE", {"style": "strong", "overflow": "fold"}),
                              ("SECURE", {"no_wrap": True}), ("HTTPONLY", {"no_wrap": True}),
                              ("SAMESITE", {"style": "muted", "no_wrap": True}))
        for c in a["cookies"]:
            ctable.add_row(c["cookie"], check_mark(c["secure"]), check_mark(c["httponly"]), c["samesite"] or "—")
        console.print()
        console.print(indent(ctable))
    console.print()
    cors = a["cors"]
    if cors["risky"] and cors["allow_credentials"]:
        theme.error(f"CORS: {cors['verdict']}")
    elif cors["risky"]:
        theme.warn(f"CORS: {cors['verdict']}")
    else:
        theme.info(f"CORS: {cors['verdict']}")
    methods = a["methods"]
    if methods["risky"]:
        theme.warn(f"Allowed methods: {', '.join(methods['allow'])} — review {', '.join(methods['risky'])}")
    elif methods["allow"]:
        theme.info(f"Allowed methods: {', '.join(methods['allow'])}")
    if show_raw:
        raw = result_table(("HEADER", {"style": "accent", "no_wrap": not compact, "overflow": "fold"}),
                           ("VALUE", {"style": "text", "overflow": "fold"}))
        for key, value in a["headers_raw"].items():
            raw.add_row(key, value)
        console.print()
        console.print(Text("  All response headers", style="muted"))
        console.print(indent(raw))
    issues = (sec["total"] - sec["score"]) + len(sec["leaks"]) + sum(1 for c in a["cookies"] if c["issues"]) \
        + int(cors["risky"]) + len(methods["risky"])
    return Outcome.from_run(run, a, summary=f"{sec['score']}/{sec['total']} headers · {issues} issues")


class HeadersScreen(_UrlScreen):
    key = "8"
    title = "HEADERS & SECURITY"
    menu_label = "Headers & Security"
    description = "Security headers, version leaks, cookie flags, CORS and HTTP methods."

    def execute(self, state):
        return run_audit(to_url(state["target"]), state["timeout"])


# ── Technology ───────────────────────────────────────────────────────────────

def run_tech(url, timeout):
    run = run_single(f"Fingerprinting {url}", lambda: fingerprint.fingerprint(url, timeout))
    if _cancelled(run) or not report_outcome(run, "") or not run.value:
        return Outcome.from_run(run)
    f = run.value
    rows = [("Status", Text(str(f["status"]), style=status_style(f["status"]))), ("Final URL", f["final_url"])]
    if f["title"]:
        rows.append(("Title", f["title"]))
    console.print(kv_panel("PAGE", rows))
    techs = f["technologies"]
    if techs:
        compact = theme.tier() == "compact"
        cols = [("TECHNOLOGY", {"style": "strong", "no_wrap": True}),
                ("VERSION", {"style": "accent", "no_wrap": True})]
        if not compact:
            cols += [("CATEGORY", {"style": "muted", "no_wrap": True}),
                     ("EVIDENCE", {"style": "faint", "overflow": "fold"})]
        table = result_table(*cols)
        for t in techs:
            row = [t["name"], t["version"] or "—"]
            if not compact:
                row += [t["category"], ", ".join(t["evidence"])]
            table.add_row(*row)
        console.print()
        console.print(indent(table))
        console.print()
        n = len(techs)
        theme.ok(f"{n} {'technology' if n == 1 else 'technologies'} identified")
        if any(t["version"] for t in techs):
            theme.note("Exact versions are worth checking against known vulnerabilities (CVE databases).")
    else:
        theme.warn("No known technology signatures matched.")
    theme.note("Signature-based: a hint, not proof.")
    return Outcome.from_run(run, f, summary=f"{len(techs)} tech")


class TechScreen(_UrlScreen):
    key = "9"
    title = "TECHNOLOGY DETECTION"
    menu_label = "Technology Detection"
    description = "Servers, languages, frameworks, CMS and libraries — with versions when visible."

    def execute(self, state):
        return run_tech(to_url(state["target"]), state["timeout"])


# ── WAF / CDN ────────────────────────────────────────────────────────────────

def run_waf(url, timeout, probe):
    run = run_single(f"Fingerprinting WAF/CDN for {url}", lambda: webaudit.waf_detect(url, timeout, probe))
    if _cancelled(run) or not report_outcome(run, "") or not run.value:
        return Outcome.from_run(run)
    w = run.value
    if w["detected"]:
        table = result_table(("PROTECTION", {"style": "strong", "no_wrap": True}),
                             ("EVIDENCE", {"style": "muted", "overflow": "fold"}))
        for d in w["detected"]:
            table.add_row(d["name"], d["evidence"])
        console.print(indent(table))
        console.print()
    else:
        theme.info("No known WAF/CDN signature in a normal response.")
    if w["probe"]:
        p = w["probe"]
        if p.get("blocked"):
            theme.warn(f"The suspicious test request was blocked (status {p.get('status') or 'connection dropped'}): "
                       "a filtering layer is active.")
        else:
            theme.info(f"The suspicious test request was not blocked (status {p['status']}).")
    names = ", ".join(d["name"] for d in w["detected"]) or "none"
    return Outcome.from_run(run, w, summary=names[:30])


class WafScreen(_UrlScreen):
    key = "10"
    title = "WAF / CDN DETECTION"
    menu_label = "WAF / CDN Detection"
    description = "Identify Cloudflare, Akamai, AWS, Imperva, Sucuri, F5 and more."
    extra_steps = (yes_no_step("probe", "Also send one suspicious test request to see if it is blocked?",
                               default=False),)

    def summary(self, state):
        return _url_summary(state, [("Test request", "yes" if state["probe"] else "no")])

    def execute(self, state):
        return run_waf(to_url(state["target"]), state["timeout"], state["probe"])


# ── Crawler ──────────────────────────────────────────────────────────────────

def run_crawl(url, depth, max_pages, timeout):
    run = run_tracked(
        "Crawling", max_pages,
        lambda progress: crawler.crawl(url, depth, max_pages, timeout, progress=progress),
        lambda page: found_line(Text.assemble((str(page.get("status") or "ERR"),
                                               status_style(page["status"]) if page.get("status") else "err"),
                                              ("  ", ""), (page["url"], "text")),
                                style="faint"),
    )
    if not report_outcome(run, "pages") or run.value is None:
        return Outcome.from_run(run)
    c = run.value
    console.print(Text.assemble(("  ", ""), (str(len(c["pages"])), "accent"), (" pages  ·  ", "muted"),
                                (str(len(c["internal_links"])), "accent"), (" links  ·  ", "muted"),
                                (str(len(c["scripts"])), "accent"), (" scripts  ·  ", "muted"),
                                (str(len(c["forms"])), "accent"), (" forms  ·  ", "muted"),
                                (str(len(c["emails"])), "accent"), (" emails", "muted"),
                                (f"  ·  {fmt_duration(run.elapsed)}", "faint")))
    show_list("Endpoints found in JavaScript", c["js_endpoints"], style="warn")
    if c["forms"]:
        table = result_table(("METHOD", {"style": "accent", "no_wrap": True}),
                             ("ACTION", {"style": "strong", "overflow": "fold"}),
                             ("FIELDS", {"style": "muted", "overflow": "fold"}))
        for form in c["forms"]:
            table.add_row(form["method"], form["action"], ", ".join(form["inputs"]) or "—")
        console.print()
        console.print(Text("  Forms", style="muted"))
        console.print(indent(table))
    show_list("Emails", c["emails"], style="strong")
    show_list("HTML comments", [x["text"] for x in c["comments"]], style="muted")
    show_list("Internal links", c["internal_links"])
    show_list("Scripts", c["scripts"])
    show_list("External hosts", c["external_hosts"], style="muted")
    return Outcome.from_run(run, c, summary=f"{len(c['pages'])} pages · {len(c['js_endpoints'])} endpoints")


class CrawlScreen(Screen):
    key = "11"
    title = "WEB CRAWLER"
    menu_label = "Web Crawler"
    description = "Follow same-site links: endpoints in JS, forms, emails, comments, external hosts."

    def steps(self):
        from ..prompts import ask_number
        s = self.settings

        def depth_step(state):
            state["depth"] = ask_number("Depth (link levels to follow)", state.get("depth", 2), 0, 5)
            state["max_pages"] = ask_number("Maximum pages", state.get("max_pages", 40), 1, 500)
        return [ask_step("target", "Start URL", validate_url), depth_step,
                advanced_step([("timeout", "Timeout (s)", lambda: s["http_timeout"], 0.5, 60.0, float)])]

    def summary(self, state):
        return _url_summary(state, [("Depth", str(state["depth"])), ("Max pages", str(state["max_pages"]))])

    def execute(self, state):
        return run_crawl(to_url(state["target"]), state["depth"], state["max_pages"], state["timeout"])


# ── robots / sitemap ─────────────────────────────────────────────────────────

def run_robots(url, timeout):
    run = run_single(f"Reading robots.txt and sitemaps for {url}", lambda: robots.discover(url, timeout))
    if _cancelled(run) or not report_outcome(run, "") or not run.value:
        return Outcome.from_run(run)
    r = run.value
    if r["robots"]:
        theme.ok(f"robots.txt found: {len(r['disallow'])} disallowed, {len(r['allow'])} allowed paths")
    else:
        theme.warn("No robots.txt")
    show_list("Disallowed (often the interesting part)", r["disallow"], style="warn")
    show_list("Allowed", r["allow"])
    console.print()
    if r["sitemaps"]:
        theme.ok(f"{len(r['sitemaps'])} sitemap(s), {len(r['sitemap_urls'])} URLs")
        show_list("Sitemap URLs", r["sitemap_urls"])
    else:
        theme.warn("No sitemap found")
    console.print()
    if r["security_txt"]:
        theme.ok(f"security.txt: {', '.join(r['security_txt']['contacts']) or r['security_txt']['url']}")
    else:
        theme.info("No security.txt (disclosure contact) published")
    return Outcome.from_run(run, r, summary=f"{len(r['disallow'])} disallow · {len(r['sitemap_urls'])} urls")


class RobotsScreen(_UrlScreen):
    key = "12"
    title = "ROBOTS & SITEMAPS"
    menu_label = "Robots & Sitemaps"
    description = "robots.txt rules, sitemap URLs and the security.txt contact."

    def execute(self, state):
        return run_robots(to_url(state["target"]), state["timeout"])
