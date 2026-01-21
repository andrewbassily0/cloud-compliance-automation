import json
import os
import time
from pathlib import Path
import requests

EVIDENCE_DIR = Path(os.getenv("EVIDENCE_DIR", "/evidence/runtime"))
NGINX_URL = os.getenv("NGINX_URL", "http://nginx:8080").rstrip("/")

# (أ) runtime mapping file path (inside container)
RUNTIME_MAP_PATH = Path(os.getenv("RUNTIME_MAP_PATH", "/repo/mappings/runtime_control_map.json"))

def ensure_dir():
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

def write_json(name: str, data):
    ensure_dir()
    path = EVIDENCE_DIR / name
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return str(path)

def read_json(path: Path):
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)

def read_jsonl(path: Path):
    rows = []
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                pass
    return rows

def req(method, url, **kwargs):
    return requests.request(method, url, timeout=8, **kwargs)

# (ب) load runtime mapping file (RUNTIME-* -> CCC-*)
def load_runtime_map():
    try:
        if RUNTIME_MAP_PATH.exists():
            return json.loads(RUNTIME_MAP_PATH.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}

def main():
    ensure_dir()
    time.sleep(2)

    summary = {
        "nginx_url": NGINX_URL,
        "checks": [],
        "notes": [],
        "ts": time.time(),
    }

    # -----------------------------
    # 1) Health + headers
    # -----------------------------
    health_ok = False
    headers = {}
    try:
        r = req("GET", f"{NGINX_URL}/health")
        health_ok = (r.status_code == 200)
        headers = {k.lower(): v for k, v in dict(r.headers).items()}
        summary["checks"].append({
            "name": "health",
            "status_code": r.status_code,
            "body": r.json() if health_ok else r.text[:200]
        })
    except Exception as e:
        summary["notes"].append(f"health call failed: {e}")

    interesting = [
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "content-security-policy",
        "strict-transport-security",
    ]
    extracted_headers = {k: headers.get(k) for k in interesting}
    write_json("headers_check.json", extracted_headers)

    # -----------------------------
    # 2) Login (admin / doctor / nurse)
    # -----------------------------
    tokens = {}
    users = {
        "admin": ("admin1", "adminpass"),
        "doctor": ("doctor1", "doctorpass"),
        "nurse": ("nurse1", "nursepass"),
    }

    for role, (u, p) in users.items():
        try:
            r = req(
                "POST",
                f"{NGINX_URL}/login",
                headers={"Content-Type": "application/json", "x-user": u, "x-role": role},
                json={"username": u, "password": p},
            )
            ok = (r.status_code == 200)
            summary["checks"].append({"name": f"login_{role}", "status_code": r.status_code})
            if ok:
                tokens[role] = r.json().get("token")
        except Exception as e:
            summary["notes"].append(f"login_{role} failed: {e}")

    # -----------------------------
    # 3) RBAC tests + basic functionality
    # -----------------------------
    get_patients_doctor_ok = False
    if tokens.get("doctor"):
        r = req(
            "GET",
            f"{NGINX_URL}/patients",
            headers={"Authorization": f"Bearer {tokens['doctor']}", "x-user": "doctor1", "x-role": "doctor"},
        )
        get_patients_doctor_ok = (r.status_code == 200)
        summary["checks"].append({"name": "get_patients_doctor", "status_code": r.status_code})

    post_patients_nurse_denied = False
    if tokens.get("nurse"):
        r = req(
            "POST",
            f"{NGINX_URL}/patients",
            headers={
                "Authorization": f"Bearer {tokens['nurse']}",
                "Content-Type": "application/json",
                "x-user": "nurse1",
                "x-role": "nurse"
            },
            json={"name": "Runtime Test Patient"},
        )
        post_patients_nurse_denied = (r.status_code == 403)
        summary["checks"].append({"name": "post_patients_nurse", "status_code": r.status_code})

    post_patients_admin_ok = False
    if tokens.get("admin"):
        r = req(
            "POST",
            f"{NGINX_URL}/patients",
            headers={
                "Authorization": f"Bearer {tokens['admin']}",
                "Content-Type": "application/json",
                "x-user": "admin1",
                "x-role": "admin"
            },
            json={"name": "Runtime Test Patient"},
        )
        post_patients_admin_ok = (r.status_code == 200)
        summary["checks"].append({"name": "post_patients_admin", "status_code": r.status_code})

    # -----------------------------
    # 4) Evidence file checks
    # -----------------------------
    audit_path = EVIDENCE_DIR / "audit.jsonl"
    config_path = EVIDENCE_DIR / "config_snapshot.json"

    audit_rows = read_jsonl(audit_path)
    audit_exists = audit_path.exists()
    audit_nonempty = len(audit_rows) >= 1
    audit_has_patients = any(r.get("path") == "/patients" for r in audit_rows)

    config_ok = False
    cfg = {}
    if config_path.exists():
        try:
            cfg = read_json(config_path)
            config_ok = True
        except Exception:
            config_ok = False

    audit_enabled_cfg = bool(cfg.get("audit_logging_enabled")) if config_ok else False
    rbac_enabled_cfg = bool(cfg.get("rbac_enabled")) if config_ok else False
    session_timeout = cfg.get("session_timeout_minutes") if config_ok else None
    session_timeout_ok = isinstance(session_timeout, int) and 1 <= session_timeout <= 60

    # -----------------------------
    # 5) Build runtime_results.json
    # -----------------------------
    def status(ok: bool):
        return "PASS" if ok else "FAIL"

    runtime_results = [
        {
            "framework": "Runtime - Availability",
            "control_id": "RUNTIME-AVAIL-01",
            "rule_id": "RT_HEALTH_001",
            "title": "Service health endpoint reachable",
            "status": status(health_ok),
            "severity": "HIGH" if not health_ok else "LOW",
            "resource": "/health",
            "provider": "testbed",
            "evidence": {"file": "runtime_evidence_summary.json"}
        },
        {
            "framework": "Runtime - Web Security",
            "control_id": "RUNTIME-WEB-HEADERS-01",
            "rule_id": "RT_HDR_001",
            "title": "Security headers present (CSP, XFO, nosniff)",
            "status": status(
                bool(extracted_headers.get("content-security-policy")) and
                bool(extracted_headers.get("x-frame-options")) and
                bool(extracted_headers.get("x-content-type-options"))
            ),
            "severity": "MEDIUM",
            "resource": "nginx",
            "provider": "testbed",
            "evidence": {"file": "headers_check.json", "headers": extracted_headers}
        },
        {
            "framework": "Runtime - Identity",
            "control_id": "RUNTIME-AUTH-LOGIN-01",
            "rule_id": "RT_AUTH_001",
            "title": "Users can authenticate (admin/doctor/nurse)",
            "status": status(all(tokens.get(r) for r in ["admin", "doctor", "nurse"])),
            "severity": "HIGH",
            "resource": "/login",
            "provider": "testbed",
            "evidence": {"file": "runtime_evidence_summary.json", "tokens_present": list(tokens.keys())}
        },
        {
            "framework": "Runtime - Access Control",
            "control_id": "RUNTIME-RBAC-READ-01",
            "rule_id": "RT_RBAC_001",
            "title": "Authenticated doctor can read patients",
            "status": status(get_patients_doctor_ok),
            "severity": "HIGH" if not get_patients_doctor_ok else "LOW",
            "resource": "/patients (GET)",
            "provider": "testbed",
            "evidence": {"file": "runtime_evidence_summary.json"}
        },
        {
            "framework": "Runtime - Access Control",
            "control_id": "RUNTIME-RBAC-WRITE-01",
            "rule_id": "RT_RBAC_002",
            "title": "Non-admin nurse cannot create patients (403)",
            "status": status(post_patients_nurse_denied),
            "severity": "CRITICAL" if not post_patients_nurse_denied else "LOW",
            "resource": "/patients (POST)",
            "provider": "testbed",
            "evidence": {"file": "runtime_evidence_summary.json"}
        },
        {
            "framework": "Runtime - Access Control",
            "control_id": "RUNTIME-RBAC-ADMIN-01",
            "rule_id": "RT_RBAC_003",
            "title": "Admin can create patients",
            "status": status(post_patients_admin_ok),
            "severity": "HIGH" if not post_patients_admin_ok else "LOW",
            "resource": "/patients (POST)",
            "provider": "testbed",
            "evidence": {"file": "runtime_evidence_summary.json"}
        },
        {
            "framework": "Runtime - Logging & Monitoring",
            "control_id": "RUNTIME-LOG-EXIST-01",
            "rule_id": "RT_LOG_001",
            "title": "Audit log file exists",
            "status": status(audit_exists),
            "severity": "HIGH" if not audit_exists else "LOW",
            "resource": "audit.jsonl",
            "provider": "testbed",
            "evidence": {"file": "audit.jsonl"}
        },
        {
            "framework": "Runtime - Logging & Monitoring",
            "control_id": "RUNTIME-LOG-NONEMPTY-01",
            "rule_id": "RT_LOG_002",
            "title": "Audit log has entries",
            "status": status(audit_nonempty),
            "severity": "HIGH" if not audit_nonempty else "LOW",
            "resource": "audit.jsonl",
            "provider": "testbed",
            "evidence": {"count": len(audit_rows), "file": "audit.jsonl"}
        },
        {
            "framework": "Runtime - Logging & Monitoring",
            "control_id": "RUNTIME-LOG-COVERAGE-01",
            "rule_id": "RT_LOG_003",
            "title": "Audit log includes /patients events",
            "status": status(audit_has_patients),
            "severity": "MEDIUM",
            "resource": "audit.jsonl",
            "provider": "testbed",
            "evidence": {"file": "audit.jsonl"}
        },
        {
            "framework": "Runtime - Configuration",
            "control_id": "RUNTIME-CONFIG-01",
            "rule_id": "RT_CFG_001",
            "title": "Config snapshot present and has RBAC/Audit flags",
            "status": status(config_ok and audit_enabled_cfg and rbac_enabled_cfg),
            "severity": "MEDIUM",
            "resource": "config_snapshot.json",
            "provider": "testbed",
            "evidence": {"file": "config_snapshot.json", "audit_logging_enabled": audit_enabled_cfg, "rbac_enabled": rbac_enabled_cfg}
        },
        {
            "framework": "Runtime - Session",
            "control_id": "RUNTIME-SESSION-01",
            "rule_id": "RT_SESS_001",
            "title": "Session timeout configured (1-60 minutes)",
            "status": status(session_timeout_ok),
            "severity": "LOW" if session_timeout_ok else "MEDIUM",
            "resource": "config_snapshot.json",
            "provider": "testbed",
            "evidence": {"session_timeout_minutes": session_timeout, "file": "config_snapshot.json"}
        },
    ]

    # (ج) Apply runtime control mapping: RUNTIME-* -> CCC-*
    runtime_map = load_runtime_map()
    for rec in runtime_results:
        rid = rec.get("control_id")
        if rid in runtime_map:
            rec["mapped_from"] = rid
            rec["control_id"] = runtime_map[rid]

    write_json("runtime_evidence_summary.json", summary)
    write_json("runtime_results.json", runtime_results)

if __name__ == "__main__":
    main()
