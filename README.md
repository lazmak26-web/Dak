# Dak Recon

An interactive reconnaissance toolkit for Termux and Linux terminals. Run `leak3rs` and pick a module from the dashboard, or call the direct commands from scripts.

> **Authorized use only.** Scan only systems you own or have explicit written permission to assess. You are responsible for complying with applicable laws and service terms.

![Dak Recon dashboard](docs/screenshots/dashboard.svg)

## Install

### Termux (Android)

```bash
pkg update
pkg install python git -y
python -m pip install --upgrade pip
python -m pip install git+https://github.com/lazmak26-web/Dak.git
```

### Linux (Kali, Ubuntu, Debian, …)

```bash
python3 -m pip install git+https://github.com/lazmak26-web/Dak.git
```

On distributions that protect the system Python (recent Debian/Ubuntu/Kali), install into a virtual environment or with `pipx`:

```bash
pipx install git+https://github.com/lazmak26-web/Dak.git
```

To upgrade an existing install, add `--upgrade` (or run `pipx upgrade dak-recon-cli`).

## Interactive dashboard

```bash
leak3rs
```

The dashboard lists every module. Type its number and press Enter:

| Key  | Module                | What it runs                                                   |
|------|-----------------------|----------------------------------------------------------------|
| `01` | Port Scanner          | TCP connect scan — common ports, a list (`80,443`) or ranges (`1-1024`) |
| `02` | Subdomain Enumeration | DNS A lookups for 36 common subdomain names                     |
| `03` | Directory Discovery   | 23 common paths, with HTTP status code and size                 |
| `04` | HTTP Headers          | One GET request, response headers in a table                    |
| `05` | Technology Detection  | Signature hints (servers, frameworks, CMS) from that response   |
| `06` | Full Recon Scan       | Pick modules, run them in order, see a summary                  |
| `07` | Settings              | Default timeouts, threads and layout                            |
| `00` | Exit                  |                                                                |

Each module asks only for what it needs (the target first), fills in sensible defaults, shows a confirmation, then runs the real scanner with a live progress bar. Findings appear as they arrive and end up in a table. After a scan:

```
  [1] Run again    [2] Main menu    [0] Exit
```

**Run again** re-asks the same questions with your previous answers pre-filled.

![Port scanner](docs/screenshots/port-scanner.svg)

### Navigation

| Input        | Action                                                      |
|--------------|-------------------------------------------------------------|
| `Enter`      | Accept the default shown in `[brackets]`                     |
| `b`          | Back one question (from the first question: back to menu)   |
| `m`          | Main menu                                                   |
| `Ctrl+C`     | Cancel: during a scan it stops and keeps what was found; at a prompt it returns to the menu; on the menu it exits |
| `Ctrl+D`     | Exit                                                        |

Invalid choices and empty targets are rejected with a message and asked again.

### Full recon

![Full recon summary](docs/screenshots/full-recon.svg)

Choose modules with `all` or numbers such as `1,3,4`. Modules run one after another; if one fails (for example DNS cannot resolve), the rest still run. The summary lists each module's status, findings and time.

### Layout

The interface reads the terminal size on every screen:

- **wide** (76+ columns): logo beside the wordmark, descriptions next to menu items
- **normal** (52–75): stacked logo and wordmark
- **compact** (under 52, e.g. Termux in portrait): small mark, short labels, narrower tables

You can force `compact` or `wide` in Settings. On terminals that are not UTF-8, the logo and symbols fall back to ASCII.

<img src="docs/screenshots/dashboard-termux.svg" alt="Compact layout for narrow terminals" width="360">

Settings are saved to `~/.config/dak-recon/settings.json` (or `$XDG_CONFIG_HOME/dak-recon/`).

## Direct commands

The original commands are unchanged, for scripting and advanced use:

```bash
leak3rs --help
leak3rs --version
leak3rs ports example.com
leak3rs ports example.com --ports 80,443,8000-8100 --json
leak3rs subdomains example.com
leak3rs dirs https://example.com
leak3rs headers https://example.com
leak3rs scan https://example.com --modules ports,subdomains,dirs,headers
```

Options on scan commands:

- `--json`: machine-readable JSON output
- `--timeout SECONDS`: network timeout (0–60)
- `--threads N`: worker count (1–100)

`--ports` now also accepts ranges such as `1-1024`. When `leak3rs` runs without a command and without a terminal (for example in a pipe), it prints the help instead of opening the dashboard.

## Web panel

The original Flask web panel is still included and runs independently:

```bash
python -m pip install flask
python app.py        # http://0.0.0.0:5000
```

## Project layout

```
recon/
  core.py               scanners (ports, subdomains, dirs, headers/tech) — shared by CLI and UI
  cli.py                entry point: direct commands, or the dashboard when no command is given
  ui/
    app.py              splash screen, dashboard, navigation loop
    theme.py            palette, console, layout tiers, status messages
    logo.py             triangle mark and wordmark (Unicode + ASCII variants)
    prompts.py          input helpers with back / menu / cancel handling
    errors.py           navigation signals and failure panels
    settings.py         saved defaults
    screens/            one module per function screen
app.py                  Flask web panel
tools/make_screenshots.py  regenerates the README screenshots from real scans
```

## Troubleshooting

- **`leak3rs: command not found`** — reopen Termux, or make sure Python's scripts directory is on `PATH` (`python -m site --user-base` shows it; add its `bin`).
- **Boxes or the logo look broken** — use a font with box-drawing and block characters (Termux's default font works), and a UTF-8 locale.
- **Subdomains find nothing on Termux** — Termux has no `/etc/resolv.conf`; Dak Recon reads `$PREFIX/etc/resolv.conf` and otherwise falls back to 1.1.1.1 / 8.8.8.8. Check your network if lookups still fail.
- **Requests time out** — raise the timeout in Settings, or with `--timeout`.

## License

MIT — see [LICENSE](LICENSE).
