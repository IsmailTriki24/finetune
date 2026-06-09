import json
import os
import re

INPUT_DIR = "top_2000"
ALLOWED_YEARS = {"2024", "2025", "2026"}
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d+$")

mapping = {}

for filename in os.listdir(INPUT_DIR):

    if not filename.endswith(".json"):
        continue

    path = os.path.join(INPUT_DIR, filename)

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    cves = []

    refs = data["bulletin"].get("references", [])

    for ref_group in refs:

        if ref_group.get("ref_type") != "CVE ID":
            continue

        for item in ref_group.get("references", []):

            cve = item.get("value", "").strip()

            if not cve.startswith("CVE-"):
                cve = "CVE-" + cve

            if not CVE_PATTERN.match(cve):
                continue

            year = cve.split("-")[1]
            if year not in ALLOWED_YEARS:
                continue

            cves.append(cve)

    mapping[filename] = sorted(set(cves))

with open("bulletin_to_cves.json", "w", encoding="utf-8") as f:
    json.dump(mapping, f, indent=2)

print(f"Saved {len(mapping)} bulletin mappings")

empty        = [k for k, v in mapping.items() if len(v) == 0]
malformed    = [
    (k, cve)
    for k, v in mapping.items()
    for cve in v
    if not CVE_PATTERN.match(cve)
]
bad_years    = [
    (k, cve)
    for k, v in mapping.items()
    for cve in v
    if cve.split("-")[1] not in ALLOWED_YEARS
]
total_cves   = sum(len(v) for v in mapping.values())
unique_cves  = len({cve for v in mapping.values() for cve in v})

print(f"\n-- Sanity check ---------------------------------------------")
print(f"  Total bulletins      : {len(mapping)}")
print(f"  Bulletins with 0 CVEs: {len(empty)}")
print(f"  Total CVE refs       : {total_cves}")
print(f"  Unique CVEs          : {unique_cves}")
print(f"  Malformed CVE IDs    : {len(malformed)}")
print(f"  CVEs outside 24/25/26: {len(bad_years)}")

if empty:
    print(f"\n  Empty bulletins (first 5): {empty[:5]}")

if malformed:
    print(f"\n  Malformed (first 5): {malformed[:5]}")

if bad_years:
    print(f"\n  Bad years (first 5): {bad_years[:5]}")

print(f"\n-- Sample output --")
for fname, cves in list(mapping.items())[:3]:
    print(f"  {fname}: {cves}")