"""Session defaults, saved to ~/.config/leak3rs/settings.json (on Windows
%APPDATA%\\leak3rs\\settings.json) when possible."""
import json
import os
from pathlib import Path

DEFAULTS = {
    "http_timeout": 4.0,   # seconds, HTTP requests (dirs, headers, tech)
    "port_timeout": 1.5,   # seconds, per TCP connect attempt
    "threads": 30,         # worker threads (ports capped at 100, dirs at 50 by core)
    "layout": "auto",      # auto | compact | wide
    "reports_dir": "",     # empty = ~/leak3rs-reports
    "auto_save": True,     # save full-recon reports automatically
}


def _path():
    if os.name == "nt" and os.environ.get("APPDATA"):
        base = os.environ["APPDATA"]
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(Path.home(), ".config")
    return Path(base) / "leak3rs" / "settings.json"


class Settings:
    def __init__(self):
        self.values = dict(DEFAULTS)
        self.saved = False

    def __getitem__(self, key):
        return self.values[key]

    def __setitem__(self, key, value):
        self.values[key] = value

    def load(self):
        try:
            data = json.loads(_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self
        for key, default in DEFAULTS.items():
            value = data.get(key)
            if isinstance(default, float) and isinstance(value, (int, float)) and 0 < value <= 60:
                self.values[key] = float(value)
            elif key == "threads" and isinstance(value, int) and 1 <= value <= 100:
                self.values[key] = value
            elif key == "layout" and value in ("auto", "compact", "wide"):
                self.values[key] = value
            elif key == "reports_dir" and isinstance(value, str):
                self.values[key] = value
            elif key == "auto_save" and isinstance(value, bool):
                self.values[key] = value
        return self

    def save(self):
        """Persist settings. Returns False (and keeps them for this session) on failure."""
        try:
            path = _path()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(self.values, indent=2), encoding="utf-8")
            self.saved = True
        except OSError:
            self.saved = False
        return self.saved

    def reset(self):
        self.values = dict(DEFAULTS)


settings = Settings()
