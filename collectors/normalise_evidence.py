#!/usr/bin/env python3
"""
normalise_evidence.py
=====================
Transforms the raw aggregated evidence produced by aggregate_all_evidence.py
into the normalised input schema expected by the Rego policy catalog.

Usage:
    python3 normalise_evidence.py <raw_evidence.json> <normalised_input.json>

The output file can be fed directly to OPA / Conftest:
    opa eval -d policies/rego_policies/ -I data.violation \
             --input normalised_input.json
"""

import json
import sys
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_ts() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_list(obj, key):
    val = obj.get(key, [])
    return val if isinstance(val, list) else []


# ---------------------------------------------------------------------------
# HIPAA schema builders
# §164.312 – Technical Safeguards
# ---------------------------------------------------------------------------

def build_access_logs(raw: dict) -> list:
    """TC-01 to TC-04: access_logs[]"""
    logs = []
    # From runtime access events
    for ev in _safe_list(raw.get("runtime", {}), "access_events"):
        logs.append({
            "id": ev.get("id", ""),
            "timestamp": ev.get("timestamp", _now_ts()),
            "user": {
                "id": ev.get("user_id") or ev.get("user", {}).get("id"),
                "role": ev.get("role", ""),
                "authenticated": ev.get("authenticated", True),
                "mfa_used": ev.get("mfa_used", False),
            },
            "resource": {
                "id": ev.get("resource_id", ""),
                "contains_ephi": ev.get("contains_ephi", False),
                "classification": ev.get("classification", ""),
            },
            "action": ev.get("action", ""),
            "session": {
                "id": ev.get("session_id", ""),
                "timeout_configured": ev.get("session_timeout_configured", True),
                "timeout_minutes": ev.get("session_timeout_minutes", 30),
                "authenticated": ev.get("authenticated", True),
            },
        })
    return logs


def build_audit_logs(raw: dict) -> list:
    """TC-05 to TC-08 / SC-14 to SC-17 / CCC-03: audit_logs[]"""
    logs = []
    # From cloud logging (CloudTrail etc.)
    for trail in _safe_list(raw.get("logging", {}), "resources"):
        logs.append({
            "id": trail.get("id", trail.get("name", "")),
            "user": trail.get("user", "system"),
            "action": trail.get("action", ""),
            "resource": trail.get("resource", ""),
            "timestamp": trail.get("timestamp", _now_ts()),
            "contains_ephi": trail.get("contains_ephi", False),
            "logged": trail.get("logged", True),
        })
    # From runtime audit events
    for ev in _safe_list(raw.get("runtime", {}), "audit_events"):
        logs.append({
            "id": ev.get("id", ""),
            "user": ev.get("user", ""),
            "action": ev.get("action", ""),
            "resource": ev.get("resource", ""),
            "timestamp": ev.get("timestamp", _now_ts()),
            "contains_ephi": ev.get("contains_ephi", False),
            "logged": ev.get("logged", True),
        })
    return logs


def build_iam_accounts(raw: dict) -> list:
    """TC-01 / TC-11 / CCC-03 to CCC-08: iam_accounts[]"""
    accounts = []
    for user in _safe_list(raw.get("iam", {}), "users"):
        accounts.append({
            "id": user.get("id", user.get("UserId", "")),
            "username": user.get("username", user.get("UserName", "")),
            "ephi_access": user.get("ephi_access", False),
            "mfa_enabled": user.get("mfa_enabled", user.get("mfa_active", False)),
            "last_login": user.get("last_login", user.get("PasswordLastUsed", "")),
            "roles": user.get("roles", []),
            "groups": user.get("groups", []),
            "access_keys": user.get("access_keys", []),
            "privileged": user.get("privileged", False),
        })
    return accounts


def build_encryption_configs(raw: dict) -> list:
    """TC-09 / TC-10 / TC-12 to TC-14: encryption_configs[]"""
    configs = []
    # Storage volumes
    for vol in _safe_list(raw.get("storage", {}), "volumes"):
        configs.append({
            "id": vol.get("id", ""),
            "type": "volume",
            "encryption_enabled": vol.get("encrypted", vol.get("encryption_enabled", False)),
            "contains_ephi": vol.get("contains_ephi", False),
            "algorithm": vol.get("algorithm", ""),
            "tls_version": vol.get("tls_version", ""),
        })
    # S3 / object storage buckets
    for bucket in _safe_list(raw.get("storage", {}), "buckets"):
        configs.append({
            "id": bucket.get("id", bucket.get("name", "")),
            "type": "bucket",
            "encryption_enabled": bucket.get("encryption_enabled", False),
            "contains_ephi": bucket.get("contains_ephi", False),
            "algorithm": bucket.get("encryption_algorithm", ""),
            "tls_version": "",
        })
    # Databases
    for db in _safe_list(raw.get("storage", {}), "databases"):
        configs.append({
            "id": db.get("id", ""),
            "type": "database",
            "encryption_enabled": db.get("encryption_enabled", False),
            "contains_ephi": db.get("contains_ephi", True),
            "algorithm": db.get("algorithm", ""),
            "tls_version": db.get("tls_version", ""),
        })
    return configs


def build_http_requests(raw: dict) -> list:
    """TC-11 / SC-08: http_requests[]"""
    requests = []
    for req in _safe_list(raw.get("runtime", {}), "http_requests"):
        requests.append({
            "id": req.get("id", ""),
            "method": req.get("method", ""),
            "path": req.get("path", ""),
            "resource": {
                "id": req.get("resource_id", ""),
                "contains_ephi": req.get("contains_ephi", False),
            },
            "session": {
                "id": req.get("session_id", ""),
                "authenticated": req.get("authenticated", True),
                "mfa_used": req.get("mfa_used", False),
            },
            "tls": {
                "enabled": req.get("tls_enabled", True),
                "version": req.get("tls_version", "TLSv1.2"),
            },
        })
    return requests


# ---------------------------------------------------------------------------
# CCC schema builders
# Domain 2: Cybersecurity Defense
# ---------------------------------------------------------------------------

def build_cloud_assets(raw: dict) -> list:
    """CCC-01 / CCC-02: cloud_assets[]"""
    assets = []
    for inst in _safe_list(raw.get("compute", {}), "instances"):
        assets.append({
            "id": inst.get("id", ""),
            "type": "compute_instance",
            "name": inst.get("name", ""),
            "tags": inst.get("tags", {}),
            "in_cmdb": inst.get("in_cmdb", False),
            "owner": inst.get("owner", ""),
            "classification": inst.get("classification", ""),
        })
    for bucket in _safe_list(raw.get("storage", {}), "buckets"):
        assets.append({
            "id": bucket.get("id", bucket.get("name", "")),
            "type": "storage_bucket",
            "name": bucket.get("name", ""),
            "tags": bucket.get("tags", {}),
            "in_cmdb": bucket.get("in_cmdb", False),
            "owner": bucket.get("owner", ""),
            "classification": bucket.get("classification", ""),
        })
    return assets


def build_firewall_rules(raw: dict) -> list:
    """CCC-13 to CCC-17: firewall_rules[]"""
    rules = []
    for sg in _safe_list(raw.get("network", {}), "security_groups"):
        for rule in sg.get("ingress_rules", []):
            rules.append({
                "id": f"{sg.get('id','')}-{rule.get('from_port',0)}",
                "security_group_id": sg.get("id", ""),
                "direction": "ingress",
                "source_cidr": rule.get("cidr", ""),
                "ports": list(range(
                    int(rule.get("from_port", 0)),
                    int(rule.get("to_port", 0)) + 1
                )) if rule.get("from_port") is not None else [],
                "protocol": rule.get("protocol", ""),
                "description": rule.get("description", ""),
            })
    return rules


def build_encryption_keys(raw: dict) -> list:
    """CCC-23 to CCC-26 / CCC-44 to CCC-47: encryption_keys[]"""
    keys = []
    for key in _safe_list(raw.get("encryption", {}), "keys"):
        keys.append({
            "id": key.get("id", key.get("KeyId", "")),
            "arn": key.get("arn", ""),
            "enabled": key.get("enabled", key.get("Enabled", False)),
            "rotation_enabled": key.get("rotation_enabled", False),
            "rotation_period_days": key.get("rotation_period_days", 365),
            "algorithm": key.get("algorithm", ""),
            "key_length": key.get("key_length", 0),
            "owner": key.get("owner", ""),
            "has_access_policy": key.get("has_access_policy", False),
            "multi_region": key.get("multi_region", False),
            "last_rotated": key.get("last_rotated", ""),
        })
    return keys


def build_backup_configs(raw: dict) -> list:
    """CCC-27 / CCC-28: backup_configs[]"""
    configs = []
    for bc in _safe_list(raw.get("storage", {}), "backup_configs"):
        configs.append({
            "id": bc.get("id", ""),
            "resource_id": bc.get("resource_id", ""),
            "enabled": bc.get("enabled", False),
            "frequency_hours": bc.get("frequency_hours", 24),
            "retention_days": bc.get("retention_days", 30),
            "encrypted": bc.get("encrypted", False),
            "offsite": bc.get("offsite", False),
            "last_tested": bc.get("last_tested", ""),
        })
    return configs


def build_vulnerability_scans(raw: dict) -> list:
    """CCC-29 / CCC-30: vulnerability_scans[]"""
    scans = []
    for scan in _safe_list(raw.get("security", {}), "vulnerability_scans"):
        scans.append({
            "id": scan.get("id", ""),
            "asset_id": scan.get("asset_id", ""),
            "last_scan_date": scan.get("last_scan_date", ""),
            "findings": scan.get("findings", []),
            "critical_count": scan.get("critical_count", 0),
            "high_count": scan.get("high_count", 0),
            "scanner": scan.get("scanner", ""),
        })
    return scans


def build_log_configs(raw: dict) -> list:
    """CCC-32 to CCC-38: log_configs[]"""
    configs = []
    for lc in _safe_list(raw.get("logging", {}), "configurations"):
        configs.append({
            "id": lc.get("id", ""),
            "resource_id": lc.get("resource_id", ""),
            "enabled": lc.get("enabled", lc.get("is_logging", False)),
            "retention_days": lc.get("retention_days", 0),
            "centralized": lc.get("centralized", False),
            "tamper_proof": lc.get("tamper_proof", False),
            "log_type": lc.get("log_type", ""),
            "covers_ephi": lc.get("covers_ephi", False),
        })
    return configs


def build_siem_config(raw: dict) -> list:
    """CCC-40 / CCC-52 to CCC-54: siem_config[]"""
    configs = []
    for sc in _safe_list(raw.get("security", {}), "siem_configs"):
        configs.append({
            "id": sc.get("id", ""),
            "name": sc.get("name", "SIEM"),
            "enabled": sc.get("enabled", False),
            "threat_intel_feeds": sc.get("threat_intel_feeds", []),
            "tracked_metrics": sc.get("tracked_metrics", {}),
            "alert_rules": sc.get("alert_rules", []),
        })
    return configs


def build_api_endpoints(raw: dict) -> list:
    """CCC-43 / CCC-55: api_endpoints[]"""
    endpoints = []
    for ep in _safe_list(raw.get("applications", {}), "api_endpoints"):
        endpoints.append({
            "id": ep.get("id", ""),
            "path": ep.get("path", ""),
            "data_classification": ep.get("data_classification", ""),
            "public_facing": ep.get("public_facing", False),
            "tls_enforced": ep.get("tls_enforced", False),
            "waf_enabled": ep.get("waf_enabled", False),
            "message_signing_enabled": ep.get("message_signing_enabled", False),
            "transaction_type": ep.get("transaction_type", ""),
        })
    return endpoints


def build_mobile_devices(raw: dict) -> list:
    """CCC-18 to CCC-20: mobile_devices[]"""
    devices = []
    raw_devices = raw.get("devices", [])
    if isinstance(raw_devices, list):
        device_list = raw_devices
    elif isinstance(raw_devices, dict):
        device_list = raw_devices.get("items", [])
    else:
        device_list = []
    for dev in device_list:
        if isinstance(dev, dict):
            devices.append({
                "id": dev.get("id", ""),
                "type": dev.get("type", "mobile"),
                "mdm_enrolled": dev.get("mdm_enrolled", False),
                "encryption_enabled": dev.get("encryption_enabled", False),
                "remote_wipe_enabled": dev.get("remote_wipe_enabled", False),
                "os_version": dev.get("os_version", ""),
                "compliant": dev.get("compliant", False),
            })
    return devices


def build_system_configs(raw: dict) -> list:
    """CCC-09 to CCC-12 / CCC-48 / CCC-49: system_configs[]"""
    configs = []
    for inst in _safe_list(raw.get("compute", {}), "instances"):
        configs.append({
            "id": inst.get("id", ""),
            "type": "compute_instance",
            "os_patched": inst.get("os_patched", False),
            "antivirus_enabled": inst.get("antivirus_enabled", False),
            "hardening_applied": inst.get("hardening_applied", False),
            "unnecessary_services_disabled": inst.get("unnecessary_services_disabled", False),
            "auto_updates_enabled": inst.get("auto_updates_enabled", False),
            "last_patch_date": inst.get("last_patch_date", ""),
        })
    return configs


# ---------------------------------------------------------------------------
# SeHE schema builders
# ---------------------------------------------------------------------------

def build_access_events(raw: dict) -> list:
    """SC-08 / SC-14 to SC-17 / SC-20 to SC-22: access_events[]"""
    events = []
    for ev in _safe_list(raw.get("runtime", {}), "access_events"):
        events.append({
            "id": ev.get("id", ""),
            "timestamp": ev.get("timestamp", _now_ts()),
            "user_id": ev.get("user_id", ""),
            "resource_id": ev.get("resource_id", ""),
            "action": ev.get("action", ""),
            "type": ev.get("type", "normal"),
            "access_type": ev.get("access_type", "normal"),
            "logged": ev.get("logged", True),
            "contains_ephi": ev.get("contains_ephi", False),
            "consent_verified": ev.get("consent_verified", False),
            "purpose_of_use": ev.get("purpose_of_use", ""),
            "data_classification": ev.get("data_classification", ""),
            "use_type": ev.get("use_type", "primary"),
        })
    return events


def build_roles(raw: dict) -> dict:
    """SC-20: roles{}"""
    roles = {}
    for role in _safe_list(raw.get("iam", {}), "roles"):
        roles[role.get("id", role.get("RoleName", ""))] = {
            "id": role.get("id", ""),
            "name": role.get("name", ""),
            "allowed_resources": role.get("allowed_resources", []),
            "permissions": role.get("permissions", []),
        }
    return roles


def build_consent_records(raw: dict) -> list:
    """SC-21 / SC-22: consent_records[]"""
    records = []
    for rec in _safe_list(raw.get("runtime", {}), "consent_records"):
        records.append({
            "id": rec.get("id", ""),
            "patient_id": rec.get("patient_id", ""),
            "status": rec.get("status", ""),
            "granted_at": rec.get("granted_at", ""),
            "expires_at": rec.get("expires_at", ""),
            "scope": rec.get("scope", []),
            "revoked": rec.get("revoked", False),
        })
    return records


def build_breach_events(raw: dict) -> list:
    """SC-23 / SC-24: breach_events[]"""
    events = []
    for ev in _safe_list(raw.get("security", {}), "breach_events"):
        events.append({
            "id": ev.get("id", ""),
            "detected_at": ev.get("detected_at", ""),
            "notified_at": ev.get("notified_at", ""),
            "notification_sent": ev.get("notification_sent", False),
            "affected_records": ev.get("affected_records", 0),
            "severity": ev.get("severity", ""),
            "remediated": ev.get("remediated", False),
        })
    return events


def build_security_incidents(raw: dict) -> list:
    """CCC-40 / CCC-52: security_incidents[]"""
    incidents = []
    for inc in _safe_list(raw.get("security", {}), "incidents"):
        incidents.append({
            "id": inc.get("id", ""),
            "detected_at": inc.get("detected_at", 0),
            "severity": inc.get("severity", "LOW"),
            "status": inc.get("status", "open"),
            "type": inc.get("type", ""),
            "notified_cst": inc.get("notified_cst", False),
        })
    return incidents


def build_notifications(raw: dict) -> list:
    """CCC-52: notifications[]"""
    notifications = []
    for n in _safe_list(raw.get("security", {}), "notifications"):
        notifications.append({
            "id": n.get("id", ""),
            "incident_id": n.get("incident_id", ""),
            "recipient_type": n.get("recipient_type", ""),
            "sent_at": n.get("sent_at", 0),
            "status": n.get("status", ""),
        })
    return notifications


def build_access_requests(raw: dict) -> list:
    """SC-20: access_requests[]"""
    requests = []
    for req in _safe_list(raw.get("runtime", {}), "access_requests"):
        requests.append({
            "id": req.get("id", ""),
            "user": {
                "id": req.get("user_id", ""),
                "role_id": req.get("role_id", ""),
            },
            "resource": req.get("resource_id", ""),
            "action": req.get("action", ""),
            "timestamp": req.get("timestamp", _now_ts()),
        })
    return requests


def build_ephi_access_events(raw: dict) -> list:
    """SC-26: ephi_access_events[]"""
    events = []
    for ev in _safe_list(raw.get("runtime", {}), "access_events"):
        if ev.get("contains_ephi", False):
            events.append({
                "id": ev.get("id", ""),
                "disclosure_date": ev.get("timestamp", ""),
                "recipient_entity": ev.get("recipient_entity", ""),
                "disclosing_entity": ev.get("disclosing_entity", ""),
                "subject_of_care_id": ev.get("patient_id", ""),
                "purpose_of_use": ev.get("purpose_of_use", ""),
            })
    return events


def build_api_requests(raw: dict) -> list:
    """SC-27: api_requests[]"""
    requests = []
    for req in _safe_list(raw.get("runtime", {}), "api_requests"):
        requests.append({
            "id": req.get("id", ""),
            "data_classification": req.get("data_classification", ""),
            "use_type": req.get("use_type", "primary"),
            "purpose_of_use": req.get("purpose_of_use", ""),
            "timestamp": req.get("timestamp", _now_ts()),
        })
    return requests


def build_notification_records(raw: dict) -> list:
    """SC-25: notification_records[]"""
    records = []
    for rec in _safe_list(raw.get("runtime", {}), "notification_records"):
        records.append({
            "id": rec.get("id", ""),
            "trigger_event_id": rec.get("trigger_event_id", ""),
            "status": rec.get("status", ""),
            "sent_at": rec.get("sent_at", ""),
            "recipient": rec.get("recipient", ""),
        })
    return records


# ---------------------------------------------------------------------------
# Main normaliser
# ---------------------------------------------------------------------------

def normalise(raw: dict) -> dict:
    """
    Transform raw aggregated evidence into the normalised Rego input schema.
    """
    return {
        "schema_version": "1.0",
        "generated_at": _now_ts(),
        "provider": raw.get("provider", "unknown"),

        # ── HIPAA §164.312 ──────────────────────────────────────────────────
        "access_logs":          build_access_logs(raw),
        "audit_logs":           build_audit_logs(raw),
        "iam_accounts":         build_iam_accounts(raw),
        "encryption_configs":   build_encryption_configs(raw),
        "http_requests":        build_http_requests(raw),

        # ── CCC Cybersecurity Defense ────────────────────────────────────────
        "cloud_assets":         build_cloud_assets(raw),
        "firewall_rules":       build_firewall_rules(raw),
        "encryption_keys":      build_encryption_keys(raw),
        "backup_configs":       build_backup_configs(raw),
        "vulnerability_scans":  build_vulnerability_scans(raw),
        "log_configs":          build_log_configs(raw),
        "siem_config":          build_siem_config(raw),
        "api_endpoints":        build_api_endpoints(raw),
        "mobile_devices":       build_mobile_devices(raw),
        "system_configs":       build_system_configs(raw),
        "security_incidents":   build_security_incidents(raw),
        "notifications":        build_notifications(raw),

        # ── SeHE Technical Policies ──────────────────────────────────────────
        "access_events":        build_access_events(raw),
        "roles":                build_roles(raw),
        "consent_records":      build_consent_records(raw),
        "breach_events":        build_breach_events(raw),
        "access_requests":      build_access_requests(raw),
        "ephi_access_events":   build_ephi_access_events(raw),
        "api_requests":         build_api_requests(raw),
        "notification_records": build_notification_records(raw),
    }


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python3 normalise_evidence.py <raw_evidence.json> <normalised_input.json>")
        sys.exit(1)

    raw_path    = sys.argv[1]
    output_path = sys.argv[2]

    with open(raw_path) as f:
        raw_evidence = json.load(f)

    normalised = normalise(raw_evidence)

    with open(output_path, "w") as f:
        json.dump(normalised, f, indent=2)

    # Summary
    total_keys = len(normalised) - 3  # exclude schema_version, generated_at, provider
    total_items = sum(
        len(v) if isinstance(v, list) else (len(v) if isinstance(v, dict) else 0)
        for k, v in normalised.items()
        if k not in ("schema_version", "generated_at", "provider")
    )
    print(f"✅ Normalisation complete: {total_keys} schema keys, {total_items} total items")
    print(f"   Output written to: {output_path}")
