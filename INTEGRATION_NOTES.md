# LEAK3RS + MHDDoS integration

- Existing LEAK3RS modules and dashboard retained.
- Added `16 · System Monitor` for local CPU, RAM, process and network counters.
- Added `17 · MHDDoS Utilities` with one-shot HTTP status/response-time, HTTP
  headers, DNS lookup, single TCP reachability and local network statistics.
- MHDDoS utility concepts are implemented as bounded LEAK3RS-native checks.
- MHDDoS traffic-flooding, amplification, proxy-rotation and anti-DDoS-bypass
  execution paths are not imported, exposed or invoked.
- MIT attribution and license are in `third_party/`.

Install and run:

```bash
python -m pip install -r requirements.txt
python -m leak3rs
```
