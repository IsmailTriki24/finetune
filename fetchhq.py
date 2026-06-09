import os
import json
from collections import defaultdict

# =========================
# CONFIG
# =========================
INPUT_DIR = "./bulletins"      # folder with 11k JSON files
OUTPUT_DIR = "./top_2000"      # output folder

os.makedirs(OUTPUT_DIR, exist_ok=True)


# =========================
# CVE EXTRACTOR
# =========================
ALLOWED_CVE_YEARS = {"2024", "2025", "2026"}

def _get_cve_refs(bulletin_inner):
    cves = []
    refs = bulletin_inner.get("references", [])
    for ref in refs:
        if ref.get("ref_type") == "CVE ID":
            for item in ref.get("references", []):
                val = item.get("value")
                if val:
                    cve = "CVE-" + val
                    year_part = cve.split("-")[1] if len(cve.split("-")) == 3 else ""
                    if year_part in ALLOWED_CVE_YEARS:
                        cves.append(cve)
    return cves


# =========================
# QUALITY FILTER
# =========================
def is_bad(b):
    b = b.get("bulletin", {})
    desc = b.get("description", "")

    if len(desc) < 120:
        return True

    cves = _get_cve_refs(b)
    if len(cves) == 0:
        return True

    return False


# =========================
# SCORING FUNCTION
# =========================
def score_bulletin(b):
    score = 0
    b = b.get("bulletin", {})

    cves = _get_cve_refs(b)

    # CVE richness
    if len(cves) >= 1:
        score += 20
    if len(cves) >= 3:
        score += 10

    # description quality
    desc = b.get("description", "")
    if len(desc) > 300:
        score += 20
    if len(desc) > 800:
        score += 10

    # CVSS / criticity
    if b.get("criticite", 0) > 0:
        score += 15

    # products/vendors
    if b.get("produits"):
        score += 15

    # classifications
    if b.get("classifications"):
        score += 10

    # references richness
    if len(b.get("references", [])) > 3:
        score += 10

    # revision history (signal of curated data)
    if b.get("revision"):
        score += 5

    return score


# =========================
# LOAD DATASET
# =========================
def load_all():
    data = []

    for f in os.listdir(INPUT_DIR):
        if not f.endswith(".json"):
            continue

        path = os.path.join(INPUT_DIR, f)

        try:
            with open(path, "r", encoding="utf-8") as fp:
                data.append(json.load(fp))
        except:
            continue

    return data


all_bulletins = load_all()
print("Loaded:", len(all_bulletins))

scored = []

for b in all_bulletins:
    if is_bad(b):
        continue
    scored.append((score_bulletin(b), b, id(b)))

scored.sort(key=lambda x: x[0], reverse=True)

print("Valid scored:", len(scored))

by_vendor = defaultdict(list)

for score, b, obj_id in scored:
    vendor = b.get("bulletin", {}).get("title", "unknown")
    by_vendor[vendor].append((score, b, obj_id))

selected_ids = set()
selected = []
vendor_limit = 150

for vendor, items in by_vendor.items():
    items = sorted(items, key=lambda x: x[0], reverse=True)
    for _, b, obj_id in items[:vendor_limit]:
        if obj_id not in selected_ids:
            selected_ids.add(obj_id)
            selected.append(b)

for score, b, obj_id in scored:
    if len(selected) >= 2000:
        break
    if obj_id not in selected_ids:
        selected_ids.add(obj_id)
        selected.append(b)

selected = selected[:2000]

print("Final dataset size:", len(selected))


# =========================
# SAVE OUTPUT
# =========================
for i, b in enumerate(selected):
    out_path = os.path.join(OUTPUT_DIR, f"bulletin_{i:05d}.json")

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(b, f, indent=2, ensure_ascii=False)

print("Done. Saved to:", OUTPUT_DIR)