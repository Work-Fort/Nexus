#!/usr/bin/env python3
"""A stand-in build step for the tests: no compiler, no CPU use.

fake_build.py NAME [--write REL ...] [--size BYTES] [--exit N] [--hold-file PATH]
              [--wait-file PATH] [--marker PATH] [--env NAME ...]

It appends "NAME start" to the marker file, waits (by polling a file, never spinning) while
--hold-file exists or until --wait-file appears, writes each --write file (relative to the
current directory, the workspace) with --size bytes, records the --env variables in
env-NAME.txt, appends "NAME end", and exits with --exit.
"""
import os
import sys
import time


def main(argv):
    name = argv[0]
    writes, envs = [], []
    size, code, hold, wait, marker = 16, 0, None, None, None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--write":
            writes.append(argv[i + 1]); i += 2
        elif a == "--size":
            size = int(argv[i + 1]); i += 2
        elif a == "--exit":
            code = int(argv[i + 1]); i += 2
        elif a == "--hold-file":
            hold = argv[i + 1]; i += 2
        elif a == "--wait-file":
            wait = argv[i + 1]; i += 2
        elif a == "--marker":
            marker = argv[i + 1]; i += 2
        elif a == "--env":
            envs.append(argv[i + 1]); i += 2
        else:
            print("unknown argument " + a, file=sys.stderr)
            return 2

    def mark(what):
        if marker:
            with open(marker, "a") as f:
                f.write(name + " " + what + "\n")

    mark("start")
    print("step " + name + " in " + os.getcwd())
    deadline = time.time() + 50
    while hold and os.path.exists(hold) and time.time() < deadline:
        time.sleep(0.05)
    while wait and not os.path.exists(wait) and time.time() < deadline:
        time.sleep(0.05)
    for rel in writes:
        d = os.path.dirname(rel)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(rel, "wb") as f:
            f.write(b"x" * size)
    if envs:
        with open("env-" + name + ".txt", "w") as f:
            for e in envs:
                f.write(e + "=" + os.environ.get(e, "") + "\n")
    mark("end")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
