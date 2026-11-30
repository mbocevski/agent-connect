"""Spike B: sum `twiggy top --format csv` shallow sizes by crate.

Code items are attributed to the first `crate[hash]::` in their name (for
`<A as B>::f`, A's crate); data segments, names and debug sections are
listed apart. Usage: python by_crate.py top.csv
"""

import csv
import re
import sys
from collections import Counter

CRATE = re.compile(r"([a-z_][a-z0-9_]*)\[[0-9a-f]{16}\]::")

by: Counter[str] = Counter()
with open(sys.argv[1], newline="") as f:
    for row in csv.DictReader(f):
        name, size = row["Name"], int(row["ShallowSize"])
        if name.startswith("custom section") or "function names" in name:
            continue  # absent from the shipped (stripped) module
        if name.startswith("data segment"):
            by["(data segments)"] += size
            continue
        m = CRATE.search(name)
        by[m.group(1) if m else "(other: std, glue, unnamed)"] += size

total = sum(by.values())
print(f"{'crate':<36}{'bytes':>10}{'share':>8}")
for crate, size in by.most_common(30):
    print(f"{crate:<36}{size:>10}{size / total:>8.1%}")
print(f"{'total (code + data)':<36}{total:>10}")
