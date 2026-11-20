"""A stand-in experiment tool for the nexus tests. Takes the flags the queue injects, checks the
server's /health, and writes tiny span files (skipping ones that exist, like the real scripts)."""
import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("sub")
ap.add_argument("--out", required=True)
ap.add_argument("--config-tag", default="")
ap.add_argument("--server-flags", default="")
ap.add_argument("--base-url", required=True)
ap.add_argument("--spans", type=int, default=2)
ap.add_argument("--sleep", type=float, default=0.0)
ap.add_argument("--exit", type=int, default=0)
ap.add_argument("--marker")
a = ap.parse_args()
try:
    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(a.base_url + "/health", timeout=5).read()
except Exception:
    sys.exit(7)
out = Path(a.out)
(out / "spans").mkdir(parents=True, exist_ok=True)
with open(out / "invocations", "a") as f:
    f.write(a.server_flags + "\n")
if a.marker:
    with open(a.marker, "a") as f:
        f.write(a.config_tag + "\n")
for i in range(a.spans):
    p = out / "spans" / f"{a.sub}-case-with-a-long-name-rep1-s{i:02d}@{a.config_tag}.json"
    if p.exists():
        continue
    time.sleep(a.sleep)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"span": p.stem, "case": "w1", "ttft_s": 1.23456, "tokens": 42 + i,
                               "summary_text": "PRIVATE free text that must never be posted",
                               "nested": {"n": i, "note": "PRIVATE nested text"}}))
    tmp.rename(p)
print("PRIVATE tool output stays in the step log")
sys.exit(a.exit)
