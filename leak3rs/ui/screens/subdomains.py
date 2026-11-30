"""Subdomain finder: wordlists (leak3rs.core.subenum) + crt.sh, wildcard filtering
and takeover hints. Also the Wayback URLs screen."""
from rich.text import Text

from ...core import SUBS, parse_target, subenum
from ...modules import dnsinfo, passive, services, wordlists
from .. import theme
from ..prompts import ask
from .base import (Outcome, Screen, advanced_step, ask_step, console, fmt_duration,
                   found_line, indent, options_menu, parse_multi, report_outcome,
                   result_table, run_single, run_tracked, show_list, validate_domain)

SOURCES = [
    (1, "Quick wordlist", f"{len(SUBS)} common names"),
    (2, "Extended wordlist", f"{len(wordlists.SUBS_EXTENDED)} names"),
    (3, "crt.sh", "certificate transparency logs (passive)"),
    (4, "Custom wordlist", "a file with one name per line"),
]


def run_subdomains(domain, sources, threads, wordlist_path=None, takeover=True):
    found = {}
    cancelled = failed = False
    words = []
    if 1 in sources:
        words += SUBS
    if 2 in sources:
        words += wordlists.SUBS_EXTENDED
    if 4 in sources and wordlist_path:
        words += wordlists.load_wordlist(wordlist_path)

    wildcard = dnsinfo.wildcard_ips(domain)
    if wildcard:
        theme.warn(f"Wildcard DNS: any name resolves to {', '.join(sorted(wildcard))}. "
                   "Results pointing only there are filtered out.")

    crt_names = []
    if 3 in sources:
        run = run_single(f"Asking crt.sh about {domain}", lambda: passive.crtsh(domain))
        if run.error is not None:
            theme.warn(f"crt.sh: {run.error}")
        elif run.cancelled:
            cancelled = True
        else:
            crt_names = [n for n in run.value if n != domain]
            theme.info(f"crt.sh lists {len(crt_names)} names under {domain}")
    labels = {}
    for w in words:
        labels.setdefault(w.strip().strip(".").lower(), "wordlist")
    for name in crt_names:
        label = name[: -(len(domain) + 1)] if name.endswith("." + domain) else ""
        if label:
            labels[label] = "crt.sh" if label not in labels else "both"
    if not labels:
        theme.warn("Nothing to resolve.")
        return Outcome(None, "cancelled" if cancelled else "done", "0 found")

    run = None
    if not cancelled:
        run = run_tracked(
            "Resolving names", len(labels),
            lambda progress: subenum(domain, log=lambda _l: None, progress=progress,
                                     words=list(labels), workers=threads),
            lambda item: found_line(Text.assemble((item["sub"], "strong"), ("  →  ", "faint"),
                                                  (", ".join(item["ips"]), "accent")))
            if not (wildcard and set(item["ips"]) <= wildcard) else None,
        )
        cancelled, failed = run.cancelled, run.error is not None
        report_outcome(run, "subdomains")
        for item in (run.value if run.value is not None else run.items):
            if wildcard and set(item["ips"]) <= wildcard:
                continue
            label = item["sub"][: -(len(domain) + 1)]
            found[item["sub"]] = {"subdomain": item["sub"], "ips": item["ips"],
                                  "source": labels.get(label, "wordlist")}

    hints = []
    if takeover and found and not cancelled:
        names = sorted(found)
        trun = run_tracked("Checking CNAMEs", len(names),
                           lambda progress: [progress(services.takeover_hint(n)) for n in names],
                           lambda h: found_line(Text.assemble((h["name"], "strong"), ("  CNAME → ", "faint"),
                                                              (f"{h['cname']} ({h['service']})", "warn")),
                                                style="warn"))
        hints = trun.items

    rows = sorted(found.values(), key=lambda r: r["subdomain"])
    if rows:
        table = result_table(("SUBDOMAIN", {"style": "strong", "overflow": "fold"}),
                             ("ADDRESSES", {"style": "accent", "overflow": "fold"}),
                             ("SOURCE", {"style": "muted", "no_wrap": True}))
        for r in rows:
            table.add_row(r["subdomain"], "\n".join(r["ips"]), r["source"])
        console.print()
        console.print(indent(table))
    console.print()
    if rows:
        elapsed = f" in {fmt_duration(run.elapsed)}" if run else ""
        theme.ok(f"{len(rows)} live subdomains from {len(labels)} candidates{elapsed}")
    elif not cancelled:
        theme.warn(f"None of the {len(labels)} candidates resolved.")
    unresolved = sorted(n for n in crt_names if n not in found)
    show_list("In crt.sh but not resolving now", unresolved, style="muted")
    if hints:
        console.print()
        theme.warn(f"{len(hints)} CNAME(s) point at services where an unclaimed resource can be taken over. "
                   "Verify manually that the target resource exists.")
    data = {"domain": domain, "wildcard_ips": sorted(wildcard), "subdomains": rows,
            "crtsh_unresolved": unresolved, "takeover_hints": hints}
    status = "cancelled" if cancelled else ("failed" if failed else "done")
    return Outcome(data, status, f"{len(rows)} found")


class SubdomainScreen(Screen):
    key = "5"
    title = "SUBDOMAIN FINDER"
    menu_label = "Subdomain Finder"
    description = "Wordlists + certificate transparency, wildcard filtering, takeover hints."

    def steps(self):
        s = self.settings

        def sources_step(state):
            console.print()
            options_menu(SOURCES)
            raw = ask("Sources (e.g. 2,3)", default=state.get("sources_raw", "2,3"),
                      validate=lambda v: (parse_multi(v, len(SOURCES), allow_all=False), v)[1])
            state["sources_raw"] = raw
            state["sources"] = parse_multi(raw, len(SOURCES), allow_all=False)
            if 4 not in state["sources"]:
                state.pop("wordlist", None)

        def wordlist_step(state):
            if 4 not in state["sources"]:
                return
            state["wordlist"] = ask("Wordlist file path", default=state.get("wordlist"),
                                    validate=lambda v: (wordlists.load_wordlist(v), v)[1])

        return [
            ask_step("target", "Domain (e.g. example.com)", validate_domain),
            sources_step,
            wordlist_step,
            advanced_step([("threads", "Threads", lambda: max(s["threads"], 20), 1, 100, int)]),
        ]

    def summary(self, state):
        names = [label for n, label, _ in SOURCES if n in state["sources"]]
        rows = [("Domain", parse_target(state["target"]).hostname), ("Sources", ", ".join(names))]
        if state.get("wordlist"):
            rows.append(("Wordlist", state["wordlist"]))
        rows.append(("Threads", str(state["threads"])))
        return rows

    def execute(self, state):
        return run_subdomains(parse_target(state["target"]).hostname, state["sources"],
                              state["threads"], state.get("wordlist"))


# ── Wayback ──────────────────────────────────────────────────────────────────

def run_wayback(domain, limit=1000):
    run = run_single(f"Reading the Wayback Machine for {domain}", lambda: passive.wayback(domain, limit))
    if not report_outcome(run, "") or run.value is None:
        return Outcome.from_run(run)
    urls = run.value
    groups = passive.classify_urls(urls)
    console.print(Text.assemble(("  ", ""), (f"{len(urls)}", "accent"), (" archived URLs  ·  ", "muted"),
                                (f"{len(groups['hosts'])}", "accent"), (" hosts  ·  ", "muted"),
                                (f"{len(groups['with_params'])}", "accent"), (" with parameters  ·  ", "muted"),
                                (f"{len(groups['interesting_files'])}", "accent"), (" interesting files", "muted")))
    show_list("Hosts", groups["hosts"], style="strong")
    show_list("Interesting files", groups["interesting_files"], style="warn")
    show_list("URLs with parameters", groups["with_params"])
    if not urls:
        theme.warn("No archived URLs.")
    data = {"domain": domain, "total": len(urls), **groups, "urls": urls}
    return Outcome.from_run(run, data, summary=f"{len(urls)} urls")


class WaybackScreen(Screen):
    key = "6"
    title = "WAYBACK URLS"
    menu_label = "Wayback URLs"
    description = "Archived URLs from the Wayback Machine: old endpoints, parameters, forgotten files."

    def steps(self):
        from ..prompts import ask_number

        def limit_step(state):
            state["limit"] = ask_number("Maximum URLs", state.get("limit", 1000), 50, 20000)
        return [ask_step("target", "Domain (e.g. example.com)", validate_domain), limit_step]

    def summary(self, state):
        return [("Domain", parse_target(state["target"]).hostname + " (and subdomains)"),
                ("Limit", f"{state['limit']} URLs"), ("Source", "web.archive.org (passive)")]

    def execute(self, state):
        return run_wayback(parse_target(state["target"]).hostname, state["limit"])
