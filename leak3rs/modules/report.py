"""Save scan results as JSON and Markdown."""
import datetime as dt
import json
import os
import re
from pathlib import Path

from .. import __version__


def default_dir():
    return str(Path.home() / "leak3rs-reports")


def _slug(text):
    text = re.sub(r"^[a-z]+://", "", text)
    return re.sub(r"[^a-zA-Z0-9.-]+", "_", text).strip("_")[:60] or "target"


def _cell(value):
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v) for v in value)
    elif isinstance(value, dict):
        value = ", ".join(f"{k}={v}" for k, v in value.items())
    return str(value).replace("|", "\\|").replace("\n", " ")


def _md(value, level):
    out = []
    if isinstance(value, dict):
        scalars = {k: v for k, v in value.items() if not isinstance(v, (dict, list))}
        if scalars:
            out += ["| Field | Value |", "|---|---|"]
            out += [f"| {k} | {_cell(v)} |" for k, v in scalars.items()]
            out.append("")
        for key, sub in value.items():
            if isinstance(sub, (dict, list)):
                out.append(f"{'#' * min(level, 6)} {key}")
                out.append("")
                out += _md(sub, level + 1)
    elif isinstance(value, list):
        if not value:
            out += ["_none_", ""]
        elif all(isinstance(v, dict) for v in value):
            keys = list(dict.fromkeys(k for v in value for k in v))
            out += ["| " + " | ".join(keys) + " |", "|" + "---|" * len(keys)]
            out += ["| " + " | ".join(_cell(v.get(k, "")) for k in keys) + " |" for v in value]
            out.append("")
        else:
            out += [f"- {_cell(v)}" for v in value]
            out.append("")
    else:
        out += [_cell(value), ""]
    return out


def save(kind, target, data, folder=None):
    """Write <folder>/<target>_<kind>_<time>.json and .md; return both paths."""
    folder = Path(os.path.expanduser(folder or default_dir()))
    folder.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    base = str(folder / f"{_slug(target)}_{_slug(kind)}_{stamp}")
    meta = {"tool": f"leak3rs {__version__}", "module": kind, "target": target,
            "date": dt.datetime.now().isoformat(timespec="seconds")}
    json_path = Path(base + ".json")
    json_path.write_text(json.dumps({"meta": meta, "results": data}, indent=2, default=str),
                         encoding="utf-8")
    lines = [f"# {kind} — {target}", "",
             f"_{meta['tool']} · {meta['date']} · authorized testing only_", ""]
    lines += _md(data, 2)
    md_path = Path(base + ".md")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return str(json_path), str(md_path)
