# dashboard/app.py
import json
from pathlib import Path
import pandas as pd
import streamlit as st

st.set_page_config(page_title="Cloud Compliance Dashboard", layout="wide")

# ---------- Helpers ----------
def load_json_from_upload(uploaded_file):
    return json.load(uploaded_file)

def load_json_from_path(p: Path):
    with p.open("r", encoding="utf-8") as f:
        return json.load(f)

def try_get(d, keys, default=None):
    """Safely get a nested key by trying multiple key options."""
    for k in keys:
        if isinstance(k, (list, tuple)):
            cur = d
            ok = True
            for kk in k:
                if isinstance(cur, dict) and kk in cur:
                    cur = cur[kk]
                else:
                    ok = False
                    break
            if ok:
                return cur
        else:
            if isinstance(d, dict) and k in d:
                return d[k]
    return default

def synthesize_from_tfplan(tfplan_dict):
    """Return a list of compliance-like records synthesized from your tfplan structure."""
    records = []

    # --- Network Ingress ---
    for ing in tfplan_dict.get("network", {}).get("ingress", []):
        cidr = ing.get("cidr", "")
        port = ing.get("port")
        behind_waf = ing.get("behind_waf", False)

        if port == 22:
            records.append({
                "framework": "Zero Trust - Network",
                "control_id": "ZT.NET.SSH-RESTRICT",
                "rule_id": "TFPLAN_NET_001",
                "status": "FAIL" if cidr == "0.0.0.0/0" else "PASS",
                "severity": "HIGH",
                "resource": f"ingress:{cidr}:{port}",
                "provider": "generic",
                "evidence": {"cidr": cidr, "port": port, "behind_waf": behind_waf}
            })

        if port == 443 and cidr == "0.0.0.0/0":
            records.append({
                "framework": "Zero Trust - Network",
                "control_id": "ZT.NET.WAF-EDGE",
                "rule_id": "TFPLAN_NET_002",
                "status": "PASS" if behind_waf else "FAIL",
                "severity": "CRITICAL",
                "resource": f"ingress:{cidr}:{port}",
                "provider": "generic",
                "evidence": {"cidr": cidr, "port": port, "behind_waf": behind_waf}
            })

    # --- Storage Buckets ---
    for b in tfplan_dict.get("storage", {}).get("buckets", []):
        name = b.get("name", "bucket")
        enc = bool(b.get("encryption", {}).get("enabled", False))
        records.append({
            "framework": "Zero Trust - Data",
            "control_id": "ZT.DATA.ENC-AT-REST",
            "rule_id": "TFPLAN_STOR_001",
            "status": "PASS" if enc else "FAIL",
            "severity": "HIGH" if not enc else "LOW",
            "resource": f"bucket:{name}",
            "provider": "generic",
            "evidence": {"bucket": name, "encryption_enabled": enc}
        })

    # --- IAM ---
    for r in tfplan_dict.get("iam", {}).get("roles", []):
        name = r.get("name", "role")
        privileged = bool(r.get("is_privileged", False))
        mfa = bool(r.get("mfa_enforced", False))
        if privileged:
            records.append({
                "framework": "Zero Trust - Identity",
                "control_id": "ZT.ID.MFA-PRIV",
                "rule_id": "TFPLAN_IAM_001",
                "status": "PASS" if mfa else "FAIL",
                "severity": "CRITICAL" if not mfa else "LOW",
                "resource": f"role:{name}",
                "provider": "generic",
                "evidence": {"role": name, "is_privileged": privileged, "mfa_enforced": mfa}
            })

    for u in tfplan_dict.get("iam", {}).get("users", []):
        uname = u.get("name", "user")
        attached = u.get("attached_policies", [])
        least_priv = all(p.get("action") == "read-only" for p in attached) if attached else True
        records.append({
            "framework": "Zero Trust - Identity",
            "control_id": "ZT.ID.LEAST-PRIV",
            "rule_id": "TFPLAN_IAM_002",
            "status": "PASS" if least_priv else "FAIL",
            "severity": "MEDIUM" if least_priv else "HIGH",
            "resource": f"user:{uname}",
            "provider": "generic",
            "evidence": {"user": uname, "attached_policies": attached}
        })

    return records

def normalize_records(raw) -> pd.DataFrame:
    """
    Normalize different possible shapes into a flat DataFrame with columns:
    ['framework','control_id','rule_id','status','severity','resource','provider','evidence','timestamp']
    """
    records = []
    containers = []

    if isinstance(raw, dict):
        for k in ["results", "artifacts", "data", "payload", "items"]:
            if k in raw:
                containers.append(raw[k])
        if not containers:
            containers = [raw]
    else:
        containers = [raw]

    def push(item):
        framework = try_get(item, ["framework", "standard", "family", "pillar"], "Unknown")
        control = try_get(item, ["control", "control_id", "controlId", "policy_id", "policyId", "controlRef"], "N/A")
        rule = try_get(item, ["rule", "rule_id", "ruleId", "check_id", "checkId"], "N/A")
        status = try_get(item, ["status", "result", "outcome", "pass"], "UNKNOWN")

        if isinstance(status, bool):
            status = "PASS" if status else "FAIL"
        status = str(status).upper()

        severity = try_get(item, ["severity", "level", "priority"], "UNSPECIFIED")
        resource = try_get(item, ["resource", "resource_id", "resourceId", "target", "address", "file_path"], "")
        provider = try_get(item, ["provider", "cloud", "platform"], "")
        evidence = try_get(item, ["evidence", "details", "explanation", "message", "errors"], "")

        if isinstance(evidence, (list, dict)):
            evidence = json.dumps(evidence, ensure_ascii=False)[:2000]

        ts = try_get(item, ["timestamp", ["meta", "timestamp"], ["metadata", "timestamp"]], None)
        if ts is None:
            ts = try_get(item, [["meta", "time"]], None)

        records.append({
            "framework": str(framework),
            "control_id": str(control),
            "rule_id": str(rule),
            "status": status,
            "severity": str(severity).upper(),
            "resource": str(resource),
            "provider": str(provider),
            "evidence": str(evidence),
            "timestamp": ts
        })

    def walk(x):
        if isinstance(x, dict):
            if any(k in x for k in ["status", "result", "rule", "rule_id", "check_id", "control", "control_id"]):
                push(x)
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for it in x:
                walk(it)

    for c in containers:
        walk(c)

    df = pd.DataFrame(records)
    if df.empty:
        return df

    df["status"] = df["status"].replace({
        "SUCCESS": "PASS", "PASSED": "PASS",
        "FAILURE": "FAIL", "FAILED": "FAIL", "ERROR": "FAIL"
    })
    df["severity"] = df["severity"].replace({
        "LOW": "LOW", "MEDIUM": "MEDIUM", "MODERATE": "MEDIUM",
        "HIGH": "HIGH", "CRITICAL": "CRITICAL",
        "UNSPECIFIED": "INFO", "INFO": "INFO"
    })
    df["covered"] = df["control_id"].apply(lambda x: str(x) != "N/A")
    return df

def kpi_block(df: pd.DataFrame):
    total_rules = len(df)
    failed = (df["status"] == "FAIL").sum()
    passed = (df["status"] == "PASS").sum()
    covered_controls = df["control_id"].nunique()
    pass_rate = (passed / total_rules * 100) if total_rules else 0.0

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Pass Rate", f"{pass_rate:.1f}%")
    c2.metric("Failed", f"{failed}")
    c3.metric("Covered Controls", f"{covered_controls}")
    c4.metric("Total Rules", f"{total_rules}")

def draw_charts(df: pd.DataFrame):
    st.subheader("Insights")
    left, right = st.columns(2)

    with left:
        st.caption("Failures by Framework")
        by_fw = df[df["status"] == "FAIL"].groupby("framework")["rule_id"].count().sort_values(ascending=False)
        if by_fw.empty:
            st.info("No failures to show.")
        else:
            st.bar_chart(by_fw)

    with right:
        st.caption("Failures by Severity")
        by_sev = df[df["status"] == "FAIL"].groupby("severity")["rule_id"].count().reindex(
            ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        ).fillna(0)
        st.bar_chart(by_sev)

def filters_ui(df: pd.DataFrame):
    st.sidebar.header("Filters")
    frameworks = ["All"] + sorted([x for x in df["framework"].dropna().unique()])
    severities = ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    statuses = ["All", "FAIL", "PASS", "SKIP", "UNKNOWN"]

    fw = st.sidebar.selectbox("Framework", frameworks, index=0)
    sev = st.sidebar.selectbox("Severity", severities, index=0)
    stt = st.sidebar.selectbox("Status", statuses, index=0)
    q = st.sidebar.text_input("Search (rule/control/resource)")

    mask = pd.Series([True] * len(df))
    if fw != "All":
        mask &= (df["framework"] == fw)
    if sev != "All":
        mask &= (df["severity"] == sev)
    if stt != "All":
        mask &= (df["status"] == stt)
    if q.strip():
        ql = q.lower()
        mask &= (
            df["rule_id"].str.lower().str.contains(ql, na=False) |
            df["control_id"].str.lower().str.contains(ql, na=False) |
            df["resource"].str.lower().str.contains(ql, na=False)
        )
    return df[mask]

def evidence_table(df: pd.DataFrame):
    st.subheader("Evidence Table")
    show_cols = ["framework", "control_id", "rule_id", "status", "severity", "resource", "provider", "evidence"]
    view = df[show_cols].copy()
    st.dataframe(view, use_container_width=True, hide_index=True)

    csv = view.to_csv(index=False).encode("utf-8")
    st.download_button("Download filtered CSV", csv, file_name="compliance_evidence_filtered.csv")

# ---------- UI ----------
st.title("Cloud Compliance Dashboard")
st.caption("View compliance results from IaC (Terraform) and Runtime (Testbed), or upload a JSON file.")

# ---------- Data Source Selector ----------
BASE = Path(__file__).resolve().parents[1]

DEFAULT_IAC_FILES = [
    BASE / "evidence" / "compliance_input.json",
    BASE / "evidence" / "input_from_tfplan.json",
    BASE / "evidence" / "checkov_details.json",
    BASE / "evidence" / "checkov.json",
]

DEFAULT_RUNTIME_FILE = BASE / "evidence" / "runtime" / "runtime_results.json"

def first_existing(paths):
    for p in paths:
        if p.exists():
            return p
    return None

st.sidebar.header("Data Source")
mode = st.sidebar.radio(
    "Choose input",
    ["Auto (IaC)", "Auto (Runtime)", "Auto (Combined)", "Upload JSON"],
    index=2
)

raw_data = None
source_label = ""

if mode == "Auto (IaC)":
    p = first_existing(DEFAULT_IAC_FILES)
    if p is None:
        st.error("No IaC evidence file found under /evidence. Generate it first or use Upload JSON.")
        st.stop()
    raw_data = load_json_from_path(p)
    source_label = f"IaC: {p.name}"

elif mode == "Auto (Runtime)":
    if not DEFAULT_RUNTIME_FILE.exists():
        st.error("No runtime_results.json found under evidence/runtime. Run the testbed collector first.")
        st.stop()
    raw_data = load_json_from_path(DEFAULT_RUNTIME_FILE)
    source_label = "Runtime: runtime_results.json"

elif mode == "Auto (Combined)":
    parts = []

    p_iac = first_existing(DEFAULT_IAC_FILES)
    if p_iac is not None:
        parts.append(load_json_from_path(p_iac))

    if DEFAULT_RUNTIME_FILE.exists():
        parts.append(load_json_from_path(DEFAULT_RUNTIME_FILE))

    if not parts:
        st.error("No evidence files found for IaC or Runtime. Generate them first or use Upload JSON.")
        st.stop()

    raw_data = {"results": parts}
    source_label = f"Combined ({'IaC' if p_iac else ''}{' + ' if p_iac and DEFAULT_RUNTIME_FILE.exists() else ''}{'Runtime' if DEFAULT_RUNTIME_FILE.exists() else ''})"

else:
    st.info("Upload mode selected. Please upload a JSON file below.")

uploaded = st.file_uploader("Upload a JSON file", type=["json"])

# If user chose Upload mode, load from uploader
if mode == "Upload JSON":
    if uploaded is None:
        st.info("Please upload a JSON file to get started.")
        st.stop()
    try:
        raw_data = load_json_from_upload(uploaded)
        source_label = "Uploaded file"
    except Exception as e:
        st.error(f"Error reading uploaded file: {e}")
        st.stop()

# From here on, raw_data is guaranteed
st.success(f"Loaded data source: {source_label}")

try:
    # Enrich with synthetic records from tfplan (only if shape matches)
    try:
        tfplan_blob = raw_data.get("results", {}).get("tfplan") if isinstance(raw_data, dict) else None
        if isinstance(tfplan_blob, dict):
            synthetic = synthesize_from_tfplan(tfplan_blob)
            raw_data.setdefault("results", {})["synthetic"] = synthetic
    except Exception as e:
        st.warning(f"Could not synthesize tfplan rules: {e}")

    df = normalize_records(raw_data)

    if df.empty:
        st.warning("No valid compliance records found in the selected data source.")
        st.stop()

    st.success(f"Loaded {len(df)} compliance records.")

    # KPIs
    kpi_block(df)

    # Charts
    draw_charts(df)

    # Filters + table
    filtered_df = filters_ui(df)
    evidence_table(filtered_df)

except Exception as e:
    st.error(f"Error processing data: {e}")
