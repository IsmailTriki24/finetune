import json
import os
import re

BULLETIN_DIR = "top_2000"
CVE_MAP_FILE = "bulletin_to_cves.json"
GCVE_CACHE   = "gcve_cache"
OUTPUT_FILE  = "dataset.jsonl"

CVSS3_VECTOR_RE = re.compile(
    r"CVSS:3\.1/"
    r"AV:([NALP])/"
    r"AC:([LH])/"
    r"PR:([NLH])/"
    r"UI:([NR])/"
    r"S:([UC])/"
    r"C:([NLH])/"
    r"I:([NLH])/"
    r"A:([NLH])"
)

CVSS3_VALUE_MAP = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S":  {"U": "Unchanged", "C": "Changed"},
    "C":  {"N": "None", "L": "Low", "H": "High"},
    "I":  {"N": "None", "L": "Low", "H": "High"},
    "A":  {"N": "None", "L": "Low", "H": "High"},
}

ASSISTANT_FIELDS = [
    "title", "title_eng",
    "short_description", "short_description_eng",
    "description", "description_eng",
    "criticite", "is_ics",
    "CvssMetrics", "references",
]

with open(CVE_MAP_FILE, "r", encoding="utf-8") as f:
    cve_map = json.load(f)

def load_gcve(cve_id):
    path = os.path.join(GCVE_CACHE, f"{cve_id}.json")
    if not os.path.exists(path):
        return None
    data = json.load(open(path, "r", encoding="utf-8"))
    if data.get("_not_found"):
        return None
    return data

def parse_cvss3_vector(vector_string):
    m = CVSS3_VECTOR_RE.search(vector_string)
    if not m:
        return {}
    groups = m.groups()
    keys = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    result = {}
    for key, val in zip(keys, groups):
        result[key] = CVSS3_VALUE_MAP.get(key, {}).get(val, val)
    return result

def extract_user_cve_data(gcve_data):
    cve_id = gcve_data.get("cveMetadata", {}).get("cveId", "")
    cna = gcve_data.get("containers", {}).get("cna", {})

    description = ""
    for desc in cna.get("descriptions", []):
        if desc.get("lang") == "en":
            description = desc.get("value", "")
            break
    if not description and cna.get("descriptions"):
        description = cna["descriptions"][0].get("value", "")

    cvss_list = []
    metrics = cna.get("metrics", [])
    for m in metrics:
        if "cvssV3_1" in m:
            v3 = m["cvssV3_1"]
            cvss_list.append({
                "version": "3.1",
                "score": v3.get("baseScore"),
                "vector": v3.get("vectorString"),
            })
        if "cvssV4_0" in m:
            v4 = m["cvssV4_0"]
            cvss_list.append({
                "version": "4.0",
                "score": v4.get("baseScore"),
                "vector": v4.get("vectorString"),
            })

    affected = []
    for item in cna.get("affected", []):
        vendor = item.get("vendor", "")
        product = item.get("product", "")
        if vendor and product:
            affected.append({"vendor": vendor, "product": product})

    cwe = ""
    for pt in cna.get("problemTypes", []):
        for desc in pt.get("descriptions", []):
            if desc.get("cweId"):
                cwe = desc["cweId"]
                break
        if cwe:
            break

    return {
        "id": cve_id,
        "description": description,
        "cvss": cvss_list,
        "affected": affected,
        "cwe": cwe,
    }

def build_cvss_metrics_from_gcve(cve_data_list):
    metrics = []
    for cve in cve_data_list:
        cve_id_short = cve["id"].replace("CVE-", "").strip()
        for cvss in cve["cvss"]:
            version = cvss.get("version", "")
            score   = cvss.get("score")
            vector  = cvss.get("vector", "") or ""

            if version == "3.1":
                parsed = parse_cvss3_vector(vector)
                metrics.append({
                    "cve_id":              cve_id_short,
                    "type_cvss":           "CVSS3",
                    "score":               str(score) if score is not None else "",
                    "vecteur_access":      parsed.get("AV", ""),
                    "complexite_access":   parsed.get("AC", ""),
                    "privileges_required": parsed.get("PR", ""),
                    "users_interactions":  parsed.get("UI", ""),
                    "scope":               parsed.get("S",  ""),
                    "confidentialite":     parsed.get("C",  ""),
                    "integrite":           parsed.get("I",  ""),
                    "disponibilite":       parsed.get("A",  ""),
                    "vector_string":       vector or None,
                })
            elif version == "4.0":
                metrics.append({
                    "cve_id":    cve_id_short,
                    "type_cvss": "CVSS4",
                    "score":     str(score) if score is not None else "",
                    "vector_string": vector or None,
                })

    return metrics

def compute_criticite(cve_data_list):
    scores = []
    for cve in cve_data_list:
        for cvss in cve["cvss"]:
            s = cvss.get("score")
            if s is not None:
                scores.append(float(s))
    return max(scores) if scores else 0.0

def build_assistant_output(bulletin_data, cve_data_list):
    bul = bulletin_data["bulletin"]
    result = {}

    user_cve_ids_short = set(
        cve["id"].replace("CVE-", "").strip()
        for cve in cve_data_list
    )

    def clean(val):
        if isinstance(val, str):
            return val.strip()
        return val

    for field in ASSISTANT_FIELDS:
        if field == "CvssMetrics":
            result["CvssMetrics"] = build_cvss_metrics_from_gcve(cve_data_list)

        elif field == "criticite":
            result["criticite"] = compute_criticite(cve_data_list)

        elif field == "references":
            val = bul.get("references", [])
            cve_refs = [grp for grp in val if grp.get("ref_type") == "CVE ID"]
            filtered_refs = []
            for grp in cve_refs:
                filtered_items = [
                    {k: clean(v) for k, v in ref.items() if k != "id" and k != "lien"}
                    for ref in grp.get("references", [])
                    if clean(ref.get("value", "")) in user_cve_ids_short
                ]
                if filtered_items:
                    filtered_refs.append({
                        "ref_type": grp.get("ref_type"),
                        "references": filtered_items,
                    })
            result["references"] = filtered_refs

        elif field == "is_ics":
            result["is_ics"] = bul.get("is_ics", False)

        elif field in bul:
            result[field] = clean(bul[field])

    return result

skipped_all_missing = 0
warned_partial       = 0
total_written        = 0

with open(OUTPUT_FILE, "w", encoding="utf-8") as out_f:
    for filename, cve_ids in sorted(cve_map.items()):
        cve_data_list = []
        missing_count = 0

        for cve_id in cve_ids:
            gcve = load_gcve(cve_id)
            if gcve is None:
                missing_count += 1
                continue
            cve_data_list.append(extract_user_cve_data(gcve))

        if not cve_data_list:
            skipped_all_missing += 1
            continue

        if missing_count > 0:
            warned_partial += 1

        bulletin_path = os.path.join(BULLETIN_DIR, filename)
        bulletin_data = json.load(open(bulletin_path, "r", encoding="utf-8"))
        assistant_output = build_assistant_output(bulletin_data, cve_data_list)

        entry = {
            "messages": [
                {"role": "user",      "content": {"cves": cve_data_list}},
                {"role": "assistant", "content": {"bulletin": assistant_output}},
            ]
        }

        out_f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        total_written += 1

print(f"Lines written        : {total_written}")
print(f"Skipped (all missing): {skipped_all_missing}")
print(f"Warned (partial)     : {warned_partial}")