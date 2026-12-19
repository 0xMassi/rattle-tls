import os
import sys

from show import hellos, show

reference, candidate = sys.argv[1], sys.argv[2]
failed = False


def flows(path):
    streams = {}
    for line in open(path):
        number, label, data = line.split()
        streams.setdefault(number, {"client": b"", "server": b""})[label] += bytes.fromhex(data)
    used = [flow["client"] for flow in streams.values() if sum(kind == 23 for kind, _, _ in records(flow["client"])) > 1]
    return used or [max((flow["client"] for flow in streams.values()), key=len)]


def records(stream):
    out, at = [], 0
    while at + 5 <= len(stream):
        length = int.from_bytes(stream[at + 3:at + 5], "big")
        out.append((stream[at], stream[at + 1:at + 3].hex(), length))
        at += 5 + length
    return out


def report(name, what, same):
    global failed
    failed |= not same
    print(f"{name:10} {what:28} {'same' if same else 'DIFFERENT'}")


for name in sorted(file[:-5] for file in os.listdir(reference) if file.endswith(".http")):
    ours, theirs = (open(f"{folder}/{name}.http").read().split() for folder in (candidate, reference))
    report(name, "request after decryption", ours == theirs and len(ours) >= 2)
    if not os.path.exists(f"{reference}/{name}.wire"):
        continue
    ours, theirs = flows(f"{candidate}/{name}.wire"), flows(f"{reference}/{name}.wire")
    described = [[show(hello, True) for stream in side for hello in hellos(stream)] for side in (ours, theirs)]
    report(name, f"{len(described[1])} hello, extensions sorted", described[0] == described[1])
    shapes = []
    for side in (ours, theirs):
        shapes.append([])
        for stream in side:
            first = records(stream)[0][2]
            shapes[-1] += [(kind, version, length - first if kind == 22 else length) for kind, version, length in records(stream)]
    report(name, f"{len(shapes[1])} records, sizes and order", shapes[0] == shapes[1])
sys.exit(failed)
