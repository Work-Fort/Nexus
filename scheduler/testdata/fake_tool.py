"""A stand-in experiment tool for the nexus tests. Takes the flags the queue injects, checks the
server's /health, and writes tiny span files (skipping ones that exist, like the real scripts)."""
import argparse
import json
import sys
import socket
import time
from pathlib import Path


def get_ok(url, timeout=5):
    """GET url (plain http, no proxy) and raise unless the answer is a 2xx or 3xx. A raw socket,
    not urllib.request: importing that pulls in ssl, email and tempfile, which costs more than
    the whole rest of this tool at every step start."""
    rest = url.split("://", 1)[1]
    hostport, _, path = rest.partition("/")
    host, _, port = hostport.rpartition(":")
    host = host.strip("[]")
    with socket.create_connection((host, int(port)), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(f"GET /{path} HTTP/1.0\r\nHost: {hostport}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    status = int(data.split(b" ", 2)[1])
    if not 200 <= status < 400:
        raise OSError(f"HTTP {status}")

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
# a tool that says "temporary failure, run me again" (a lost host): this exit status, on the first run in
# this --out only; a run in a directory the tool has run in before exits with --exit
ap.add_argument("--exit-first", type=int, default=0)
ap.add_argument("--model", default="")  # a flag of its own beside --models and --model-label
ap.add_argument("--model-label", default="")
ap.add_argument("--models", default="")
# a stand-in for a build tool: it does not use the model server (and says when it answers
# although it should be down), and it can put an image into the fake machine's store
ap.add_argument("--no-server", action="store_true")
# a tool that pauses by request file: it finishes the span it is on, starts no new one,
# and exits 75 when <out>/pause.request is there
ap.add_argument("--honour-pause", action="store_true")
ap.add_argument("--image-store", default="")
ap.add_argument("--image", default="")
ap.add_argument("--progress", default="no", choices=["no", "yes", "bad"])
# the unit a progress report names, and a factor on done and total (bytes of a download: --unit bytes --scale 1000000000)
ap.add_argument("--unit", default="spans")
ap.add_argument("--scale", type=int, default=1)
# a background-lane stand-in: it does not need the model server (none is started for it)
ap.add_argument("--ignore-server", action="store_true")
# a stalled tool: while this file exists, the tool reports nothing new and waits (before each unit)
ap.add_argument("--hold", default="")
# a tool held inside a span (opt-in, for tests that must act while a span is in flight): at span
# --hold-span, past the --honour-pause check, it writes <--hold-in-span>.held and waits while the
# --hold-in-span file exists, then finishes that span (bounded, so a lost test never leaves it behind)
ap.add_argument("--hold-in-span", default="")
ap.add_argument("--hold-span", type=int, default=-1)
# a tool that needs an external host (a resource of the fake machine): it exits 70 at once when this file
# (the resource's "ready" file) is missing, and --lose removes the file as the first run says "gone"
ap.add_argument("--needs", default="")
ap.add_argument("--lose", default="")
a = ap.parse_args()
if a.needs and not Path(a.needs).exists():
    sys.exit(70)
if not a.ignore_server:
    try:
        get_ok(a.base_url + "/health")
        if a.no_server:
            sys.exit(9)  # the model server answers during a step that runs with it stopped
    except Exception:
        if not a.no_server:
            sys.exit(7)
out = Path(a.out)
first_run = not (out / "invocations").exists()
(out / "spans").mkdir(parents=True, exist_ok=True)
with open(out / "invocations", "a") as f:
    f.write(a.server_flags + "\n")
if a.marker:
    with open(a.marker, "a") as f:
        f.write(a.config_tag + "\n")


def progress(done, current=""):
    """Say how far this step is, the way a real tool may: write a temporary file, rename it."""
    if a.progress == "no":
        return
    tmp = out / "progress.json.tmp"
    if a.progress == "bad":
        tmp.write_text(json.dumps({"done": done + a.spans + 1, "total": a.spans, "unit": "PRIVATE free text"}))
    else:
        tmp.write_text(json.dumps({"done": done * a.scale, "total": a.spans * a.scale, "unit": a.unit, "updated": int(time.time()),
                                   "current": current or "PRIVATE text, not an id"}))
    tmp.rename(out / "progress.json")


names = [out / "spans" / f"{a.sub}-case-with-a-long-name-rep1-s{i:02d}@{a.config_tag}.json" for i in range(a.spans)]
done = sum(p.exists() for p in names)  # work finished by an earlier run counts as done from the start
progress(done)
for i, p in enumerate(names):
    if p.exists():
        continue
    while a.hold and Path(a.hold).exists():
        time.sleep(0.02)
    if a.honour_pause and (out / "pause.request").exists():
        sys.exit(75)
    if a.hold_in_span and i == a.hold_span:
        Path(a.hold_in_span + ".held").write_text(str(i))
        end = time.monotonic() + 120
        while Path(a.hold_in_span).exists() and time.monotonic() < end:
            time.sleep(0.02)
    time.sleep(a.sleep)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"span": p.stem, "case": "w1", "ttft_s": 1.23456, "tokens": 42 + i,
                               "summary_text": "PRIVATE free text that must never be posted",
                               "nested": {"n": i, "note": "PRIVATE nested text"}}))
    tmp.rename(p)
    done += 1
    progress(done, f"s{i:02d}")
if a.image_store and a.image:
    with open(a.image_store, "a") as f:  # "built": the image is in the store from now on
        f.write(a.image + "\n")
print("PRIVATE tool output stays in the step log")
if first_run and a.exit_first and a.lose:
    Path(a.lose).unlink(missing_ok=True)
sys.exit(a.exit_first if first_run and a.exit_first else a.exit)
