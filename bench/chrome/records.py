import sys

streams = {}
for line in sys.stdin:
    number, label, data = line.split()
    streams.setdefault((number, label), []).append(bytes.fromhex(data))
for (number, label), chunks in sorted(streams.items()):
    data = b"".join(chunks)
    writes = " ".join(str(len(chunk)) for chunk in chunks[:6])
    records, at = [], 0
    while at + 5 <= len(data) and len(records) < 12:
        length = int.from_bytes(data[at + 3:at + 5], "big")
        records.append(f"{data[at]}:{data[at + 1:at + 3].hex()}:{length}")
        at += 5 + length
    print(number, label, "writes", writes, "records", " ".join(records))
