#!/usr/bin/env python3
import json, sys, pathlib

if len(sys.argv) < 3:
    print("Usage: collect_tfplan_to_input.py <tfplan.json> <out.json>")
    sys.exit(1)

plan_path = pathlib.Path(sys.argv[1])
out_path  = pathlib.Path(sys.argv[2])

plan = json.loads(plan_path.read_text())

# This is a simplified example: extract our simulated evidence from outputs
outputs = plan.get("planned_values", {}).get("outputs", {}) or plan.get("values", {}).get("outputs", {})

# Fallback: some Terraform JSON formats differ; try both structures
compliance = outputs.get("compliance_input", {}).get("value") if outputs else None
if not compliance:
    # try resources path (for older show-json variants)
    compliance = {
        "network":  {"ingress": []},
        "storage":  {"buckets": []},
        "iam":      {"users": [], "roles": []}
    }

normalized = {
    "network": compliance.get("network", {"ingress": []}),
    "storage": compliance.get("storage", {"buckets": []}),
    "iam":     compliance.get("iam", {"users": [], "roles": []})
}

out_path.write_text(json.dumps(normalized, indent=2))
print(f"Wrote normalized input → {out_path}")

