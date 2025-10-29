# Architecture (Compliance Automation)

**Mapping YAML** (Control → Rule → Evidence) is the source of truth.
**Rego policies** interpret rules and validate evidence produced by IaC and runtime collectors.

Layers:
- **Mapping**: `mappings/controls_map.yaml`
- **IaC**: Terraform modules produce deploy plan/state → `evidence/tfplan.json`
- **Collectors**: Convert plan/state to normalized `evidence/input_*.json`
- **Policy Evaluation (OPA)**: Rego packages per domain
- **Reports**: CLI output + CI annotations (extend later to a dashboard)

---

