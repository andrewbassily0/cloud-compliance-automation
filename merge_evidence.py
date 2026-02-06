import json
from pathlib import Path

evidence_dir = Path("evidence")
out = evidence_dir / "compliance_input.json"

merged = {"results": {}}

# ---------- helpers ----------
def to_upper_or_info(x):
    return (x or "INFO").upper()

def add_checkov_records(container, bucket):
    """Extract records from a single Checkov result container (dict with 'results')."""
    results = container.get("results", {}) if isinstance(container, dict) else {}
    recs = []

    for item in results.get("failed_checks", []) or []:
        recs.append({
            "framework": "IaC - Checkov",
            "control_id": "N/A",
            "rule_id": item.get("check_id"),
            "status": "FAIL",
            "severity": to_upper_or_info(item.get("severity")),
            "resource": item.get("resource") or item.get("file_path"),
            "provider": item.get("repo_file_path") or "",
            "evidence": {
                "check_name": item.get("check_name"),
                "file_path": item.get("file_path"),
                "guideline": item.get("guideline")
            }
        })

    for item in results.get("passed_checks", []) or []:
        recs.append({
            "framework": "IaC - Checkov",
            "control_id": "N/A",
            "rule_id": item.get("check_id"),
            "status": "PASS",
            "severity": to_upper_or_info(item.get("severity")),
            "resource": item.get("resource") or item.get("file_path"),
            "provider": item.get("repo_file_path") or "",
            "evidence": {
                "check_name": item.get("check_name"),
                "file_path": item.get("file_path")
            }
        })

    bucket.extend(recs)

# ---------- 1) tfplan (اختياري) ----------
tfplan_synth = evidence_dir / "input_from_tfplan.json"
if tfplan_synth.exists():
    with open(tfplan_synth) as f:
        tfplan_data = json.load(f)
    merged["results"]["tfplan"] = tfplan_data
    print(f"✅ Loaded tfplan synthetic (keys: {list(tfplan_data.keys())[:5]})")

# ---------- 2) checkov ----------
ck_file = evidence_dir / "checkov_details.json"
checkov_records = []
if ck_file.exists():
    with open(ck_file) as f:
        c = json.load(f)

    # c يمكن أن يكون dict واحد أو list من التقارير
    if isinstance(c, list):
        for idx, part in enumerate(c):
            if isinstance(part, dict) and "results" in part:
                add_checkov_records(part, checkov_records)
            else:
                try:
                    for sub in (part or []):
                        if isinstance(sub, dict):
                            add_checkov_records(sub, checkov_records)
                except Exception as e:
                    print(f"⚠️ Could not parse checkov part {idx}: {e}")
    elif isinstance(c, dict) and "results" in c:
        add_checkov_records(c, checkov_records)
    else:
        print("⚠️ Unrecognized checkov_details.json format")
    merged["results"]["checkov"] = checkov_records
    print(f"✅ Loaded {len(checkov_records)} Checkov records")
# ---------- 3) other evidence files  ----------
other_files = ["cloud_compliance_results.json"]
for of in other_files:
    p = evidence_dir / of
    if p.exists():
        with open(p) as f:
            data = json.load(f)
        merged["results"][of.replace(".json", "")] = data.get("results", {})
        print(f"✅ Loaded evidence from {of} (keys: {list(data.get('results', {}).keys())[:5]})")
# ---------- Write merged output ----------
with open(out, "w") as f:
    json.dump(merged, f, indent=2)
print(f"✅ Merged evidence written to {out}")
# ---------- Synthesizer function for tfplan (dashboard/app.py) ----------
def synthesize_from_tfplan(tfplan_dict):
    """Generate synthetic compliance records from a tfplan dict."""
    records = []
    # مثال بسيط: تحقق من وجود مستخدمين IAM مع سياسات غير read-only
    for u in tfplan_dict.get("iam", {}).get("users", []):
        uname = u.get("name", "user")
        attached = u.get("attached_policies", [])
        # اعتبر أي policy غير read-only = خطر (تبسيط)
        least_priv = all(p.get("action") == "read-only" for p in attached) if attached else True
        records.append({
            "framework": "Zero Trust - Identity",
            "control_id": "ZT-001",
            "rule_id": "IAM-LEAST-PRIVILEGE",
            "status": "PASS" if least_priv else "FAIL",
            "severity": "HIGH" if not least_priv else "INFO",
            "resource": f"iam_user/{uname}",
            "provider": "aws",
            "evidence": {
                "user_name": uname,
                "attached_policies": attached
            }
        })
    return records
