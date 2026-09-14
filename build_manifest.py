import os, csv

SRC_DIR = os.path.join("data", "malicious", "EVTX-ATTACK-SAMPLES")
rows = []
for root, _, files in os.walk(SRC_DIR):
    for f in files:
        if f.endswith(".evtx"):
            rows.append({
                "filepath": os.path.join(root, f),
                "folder": os.path.basename(root),
                "filename": f,
            })

with open("manifest.csv", "w", newline="") as out:
    writer = csv.DictWriter(out, fieldnames=["filepath", "folder", "filename"])
    writer.writeheader()
    writer.writerows(rows)

print(f"{len(rows)} files catalogued into manifest.csv")
