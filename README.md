# Dak Recon CLI

A Termux/Linux command-line interface for the reconnaissance functions from the Dak Recon Panel. The existing Flask panel (`app.py`) remains available separately.

> **Authorized use only:** Run scans only against systems you own or have explicit permission to assess. You are responsible for complying with applicable laws and service terms.

## Install on Termux

```bash
pkg update
pkg install python git -y
python -m pip install --upgrade pip
python -m pip install git+https://github.com/USERNAME/REPO.git
```

Replace `USERNAME/REPO` with your public GitHub repository path. Once installed, the command is `recon`.

## Install from a local checkout

```bash
python -m pip install .
```

## Commands

```bash
recon --help
recon --version
recon ports example.com
recon ports example.com --ports 80,443,8080 --json
recon subdomains example.com
recon dirs https://example.com
recon headers https://example.com
recon scan https://example.com --modules ports,subdomains,dirs,headers
```

Options available on scan commands:

- `--json`: machine-readable JSON output
- `--timeout SECONDS`: network timeout (0–60)
- `--threads N`: worker count (1–100)

## Web panel

The original Flask web panel can still be run with:

```bash
python app.py
```

Install its additional dependency first if needed:

```bash
python -m pip install flask
```

## Troubleshooting

- If `recon: command not found`, close and reopen Termux or ensure Python's scripts directory is on `PATH`.
- If DNS lookups fail, verify the domain and your network connection.
- If a request times out, retry with a larger `--timeout` value.
- On Termux, install packages through `pkg` and use a current Python version.

## Notes

This package uses Python networking libraries and common-word lists. It does not require Railway to perform CLI scans. Railway may continue hosting the web panel independently.
