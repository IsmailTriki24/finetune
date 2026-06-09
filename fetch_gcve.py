import json
import os
import time
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

INPUT_FILE  = "bulletin_to_cves.json"
CACHE_DIR   = "gcve_cache"
FAILED_LOG  = "gcve_failed.json"
GCVE_URL    = "https://db.gcve.eu/api/vulnerability/{cve_id}"
MAX_RETRIES = 3
WORKERS     = 16

os.makedirs(CACHE_DIR, exist_ok=True)

with open(INPUT_FILE, "r", encoding="utf-8") as f:
    mapping = json.load(f)

all_cves = sorted({cve for cves in mapping.values() for cve in cves})
print(f"Total unique CVEs to fetch: {len(all_cves)}")

already_cached = {
    f.replace(".json", "")
    for f in os.listdir(CACHE_DIR)
    if f.endswith(".json")
}
to_fetch = [c for c in all_cves if c not in already_cached]
print(f"Already cached: {len(already_cached)}  |  To fetch: {len(to_fetch)}")

if not to_fetch:
    print("Nothing to fetch, all cached.")
else:
    failed = {}

    def fetch_one(cve_id):
        url = GCVE_URL.format(cve_id=cve_id)
        out_path = os.path.join(CACHE_DIR, f"{cve_id}.json")

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                req = urllib.request.Request(
                    url,
                    headers={"User-Agent": "bulletin-dataset-builder/1.0"}
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    raw = resp.read().decode("utf-8")
                data = json.loads(raw)
                with open(out_path, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)
                return (cve_id, "ok")
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    with open(out_path, "w", encoding="utf-8") as f:
                        json.dump({"_not_found": True, "cve_id": cve_id}, f)
                    return (cve_id, "404")
                else:
                    if attempt == MAX_RETRIES:
                        return (cve_id, f"HTTP {e.code}")
                    time.sleep(0.5)
            except Exception as e:
                if attempt == MAX_RETRIES:
                    return (cve_id, f"ERROR {e}")
                time.sleep(0.5)

        return (cve_id, "max_retries")

    done_count = 0
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {pool.submit(fetch_one, c): c for c in to_fetch}
        for fut in as_completed(futures):
            cve_id, status = fut.result()
            done_count += 1
            if status not in ("ok", "404"):
                failed[cve_id] = status
            if done_count % 500 == 0:
                print(f"  Progress: {done_count}/{len(to_fetch)}, failed={len(failed)}")

    print(f"  Fetched: {done_count}/{len(to_fetch)}, failed={len(failed)}")

cached_now = len([f for f in os.listdir(CACHE_DIR) if f.endswith(".json")])
not_found = 0
for f in os.listdir(CACHE_DIR):
    if not f.endswith(".json"):
        continue
    try:
        j = json.load(open(os.path.join(CACHE_DIR, f)))
        if j.get("_not_found"):
            not_found += 1
    except Exception:
        pass

print(f"\n-- Done -----------------------------------------------------")
print(f"  Total cached files : {cached_now}")
print(f"  Not found (404)    : {not_found}")
print(f"  Failed (errors)    : {len(failed)}")
print(f"  Success rate       : {cached_now - not_found}/{len(all_cves)}")

if failed:
    with open(FAILED_LOG, "w", encoding="utf-8") as f:
        json.dump(failed, f, indent=2)
    print(f"  Failed CVEs saved to: {FAILED_LOG}")