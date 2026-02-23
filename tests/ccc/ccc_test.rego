package ccc_test

# ============================================================
# CCC Cybersecurity Defense (Domain 2) — Unit Tests
# Controls: CCC-01 to CCC-51
# Run with: opa test policies/rego_policies/ccc/ tests/ccc/ -v
# ============================================================

# ── CCC-01 / CCC-02: Asset Management ────────────────────────────────────────

test_ccc01_violation_untagged_asset if {
	import data.ccc.asset_management
	asset_management.violation with input as {
		"cloud_assets": [{
			"id": "asset-1",
			"type": "compute_instance",
			"tags": {},
			"in_cmdb": true,
			"owner": "team-a",
		}],
	}
}

test_ccc01_allow_tagged_asset if {
	import data.ccc.asset_management
	not asset_management.violation with input as {
		"cloud_assets": [{
			"id": "asset-1",
			"type": "compute_instance",
			"tags": {"env": "prod", "owner": "team-a"},
			"in_cmdb": true,
			"owner": "team-a",
		}],
	}
}

test_ccc02_violation_not_in_cmdb if {
	import data.ccc.asset_management
	asset_management.violation with input as {
		"cloud_assets": [{
			"id": "asset-2",
			"type": "storage_bucket",
			"tags": {"env": "prod"},
			"in_cmdb": false,
			"owner": "team-b",
		}],
	}
}

# ── CCC-03 to CCC-08: Identity and Access Management ─────────────────────────

test_ccc03_violation_shared_account if {
	import data.ccc.iam
	iam.violation with input as {
		"audit_logs": [{"id": "log-1", "user": "root", "action": "login"}],
	}
}

test_ccc03_allow_named_account if {
	import data.ccc.iam
	not iam.violation with input as {
		"audit_logs": [{"id": "log-1", "user": "alice@example.com", "action": "login"}],
	}
}

test_ccc04_violation_no_mfa if {
	import data.ccc.iam
	iam.violation with input as {
		"iam_accounts": [{"id": "u1", "ephi_access": true, "mfa_enabled": false, "privileged": false}],
		"audit_logs": [],
	}
}

test_ccc05_violation_wildcard_policy if {
	import data.ccc.iam
	iam.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"mfa_enabled": true,
			"ephi_access": false,
			"roles": [{"permissions": ["*"]}],
			"privileged": false,
		}],
		"audit_logs": [],
	}
}

test_ccc06_violation_privileged_no_review if {
	import data.ccc.iam
	iam.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"mfa_enabled": true,
			"ephi_access": false,
			"privileged": true,
			"last_reviewed": "",
			"roles": [],
		}],
		"audit_logs": [],
	}
}

test_ccc07_violation_stale_key if {
	import data.ccc.iam
	iam.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"mfa_enabled": true,
			"ephi_access": false,
			"privileged": false,
			"access_keys": [{"age_days": 100, "active": true}],
			"roles": [],
		}],
		"audit_logs": [],
	}
}

test_ccc08_allow_compliant_account if {
	import data.ccc.iam
	not iam.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"mfa_enabled": true,
			"ephi_access": false,
			"privileged": false,
			"access_keys": [],
			"roles": [{"permissions": ["read:s3"]}],
		}],
		"audit_logs": [],
	}
}

# ── CCC-09 to CCC-12: System Protection ──────────────────────────────────────

test_ccc09_violation_no_antivirus if {
	import data.ccc.system_protection
	system_protection.violation with input as {
		"system_configs": [{
			"id": "vm-1",
			"antivirus_enabled": false,
			"os_patched": true,
			"hardening_applied": true,
			"unnecessary_services_disabled": true,
		}],
	}
}

test_ccc10_violation_not_patched if {
	import data.ccc.system_protection
	system_protection.violation with input as {
		"system_configs": [{
			"id": "vm-1",
			"antivirus_enabled": true,
			"os_patched": false,
			"hardening_applied": true,
			"unnecessary_services_disabled": true,
		}],
	}
}

test_ccc11_violation_not_hardened if {
	import data.ccc.system_protection
	system_protection.violation with input as {
		"system_configs": [{
			"id": "vm-1",
			"antivirus_enabled": true,
			"os_patched": true,
			"hardening_applied": false,
			"unnecessary_services_disabled": true,
		}],
	}
}

test_ccc12_violation_unnecessary_services if {
	import data.ccc.system_protection
	system_protection.violation with input as {
		"system_configs": [{
			"id": "vm-1",
			"antivirus_enabled": true,
			"os_patched": true,
			"hardening_applied": true,
			"unnecessary_services_disabled": false,
		}],
	}
}

test_ccc09_allow_compliant_system if {
	import data.ccc.system_protection
	not system_protection.violation with input as {
		"system_configs": [{
			"id": "vm-1",
			"antivirus_enabled": true,
			"os_patched": true,
			"hardening_applied": true,
			"unnecessary_services_disabled": true,
		}],
	}
}

# ── CCC-13 to CCC-17: Network Security ───────────────────────────────────────

test_ccc13_violation_ssh_open_internet if {
	import data.ccc.network_security
	network_security.violation with input as {
		"firewall_rules": [{
			"id": "r-1",
			"source_cidr": "0.0.0.0/0",
			"ports": [22],
			"direction": "ingress",
		}],
	}
}

test_ccc14_violation_rdp_open_internet if {
	import data.ccc.network_security
	network_security.violation with input as {
		"firewall_rules": [{
			"id": "r-2",
			"source_cidr": "0.0.0.0/0",
			"ports": [3389],
			"direction": "ingress",
		}],
	}
}

test_ccc13_allow_restricted_ssh if {
	import data.ccc.network_security
	not network_security.violation with input as {
		"firewall_rules": [{
			"id": "r-1",
			"source_cidr": "10.0.0.0/8",
			"ports": [22],
			"direction": "ingress",
		}],
	}
}

test_ccc15_allow_no_mgmt_ports if {
	import data.ccc.network_security
	not network_security.violation with input as {
		"firewall_rules": [{
			"id": "r-3",
			"source_cidr": "0.0.0.0/0",
			"ports": [443],
			"direction": "ingress",
		}],
	}
}

# ── CCC-18 to CCC-20: Mobile Security ────────────────────────────────────────

test_ccc18_violation_no_mdm if {
	import data.ccc.mobile_security
	mobile_security.violation with input as {
		"mobile_devices": [{
			"id": "dev-1",
			"mdm_enrolled": false,
			"encryption_enabled": true,
			"remote_wipe_enabled": true,
		}],
	}
}

test_ccc19_violation_no_encryption if {
	import data.ccc.mobile_security
	mobile_security.violation with input as {
		"mobile_devices": [{
			"id": "dev-1",
			"mdm_enrolled": true,
			"encryption_enabled": false,
			"remote_wipe_enabled": true,
		}],
	}
}

test_ccc20_violation_no_remote_wipe if {
	import data.ccc.mobile_security
	mobile_security.violation with input as {
		"mobile_devices": [{
			"id": "dev-1",
			"mdm_enrolled": true,
			"encryption_enabled": true,
			"remote_wipe_enabled": false,
		}],
	}
}

test_ccc18_allow_compliant_device if {
	import data.ccc.mobile_security
	not mobile_security.violation with input as {
		"mobile_devices": [{
			"id": "dev-1",
			"mdm_enrolled": true,
			"encryption_enabled": true,
			"remote_wipe_enabled": true,
		}],
	}
}

# ── CCC-21 / CCC-22: Data Protection ─────────────────────────────────────────

test_ccc21_violation_unencrypted_ephi if {
	import data.ccc.data_protection
	data_protection.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"encryption_enabled": false,
			"contains_ephi": true,
		}],
	}
}

test_ccc22_violation_no_classification if {
	import data.ccc.data_protection
	data_protection.violation with input as {
		"cloud_assets": [{
			"id": "bucket-1",
			"classification": "",
			"tags": {"env": "prod"},
			"in_cmdb": true,
		}],
		"encryption_configs": [],
	}
}

test_ccc21_allow_encrypted if {
	import data.ccc.data_protection
	not data_protection.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"encryption_enabled": true,
			"contains_ephi": true,
		}],
		"cloud_assets": [],
	}
}

# ── CCC-23 to CCC-26: Cryptography ───────────────────────────────────────────

test_ccc23_violation_weak_algorithm if {
	import data.ccc.cryptography
	cryptography.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"encryption_enabled": true,
			"algorithm": "DES",
			"contains_ephi": true,
		}],
		"encryption_keys": [],
	}
}

test_ccc24_violation_no_rotation if {
	import data.ccc.cryptography
	cryptography.violation with input as {
		"encryption_keys": [{
			"id": "key-1",
			"rotation_enabled": false,
			"rotation_period_days": 365,
			"enabled": true,
		}],
		"encryption_configs": [],
	}
}

test_ccc25_violation_long_rotation if {
	import data.ccc.cryptography
	cryptography.violation with input as {
		"encryption_keys": [{
			"id": "key-1",
			"rotation_enabled": true,
			"rotation_period_days": 400,
			"enabled": true,
		}],
		"encryption_configs": [],
	}
}

test_ccc26_allow_compliant_key if {
	import data.ccc.cryptography
	not cryptography.violation with input as {
		"encryption_keys": [{
			"id": "key-1",
			"rotation_enabled": true,
			"rotation_period_days": 90,
			"enabled": true,
		}],
		"encryption_configs": [],
	}
}

# ── CCC-27 / CCC-28: Backup and Recovery ─────────────────────────────────────

test_ccc27_violation_no_backup if {
	import data.ccc.backup_recovery
	backup_recovery.violation with input as {
		"backup_configs": [{
			"id": "bc-1",
			"enabled": false,
			"encrypted": true,
			"offsite": true,
			"retention_days": 30,
		}],
	}
}

test_ccc28_violation_no_offsite if {
	import data.ccc.backup_recovery
	backup_recovery.violation with input as {
		"backup_configs": [{
			"id": "bc-1",
			"enabled": true,
			"encrypted": true,
			"offsite": false,
			"retention_days": 30,
		}],
	}
}

test_ccc27_allow_compliant_backup if {
	import data.ccc.backup_recovery
	not backup_recovery.violation with input as {
		"backup_configs": [{
			"id": "bc-1",
			"enabled": true,
			"encrypted": true,
			"offsite": true,
			"retention_days": 30,
		}],
	}
}

# ── CCC-29 / CCC-30: Vulnerability Management ────────────────────────────────

test_ccc29_violation_critical_findings if {
	import data.ccc.vuln_management
	vuln_management.violation with input as {
		"vulnerability_scans": [{
			"id": "scan-1",
			"asset_id": "vm-1",
			"critical_count": 3,
			"high_count": 0,
			"last_scan_date": "2025-01-01",
		}],
	}
}

test_ccc30_violation_high_findings if {
	import data.ccc.vuln_management
	vuln_management.violation with input as {
		"vulnerability_scans": [{
			"id": "scan-1",
			"asset_id": "vm-1",
			"critical_count": 0,
			"high_count": 5,
			"last_scan_date": "2025-01-01",
		}],
	}
}

test_ccc29_allow_clean_scan if {
	import data.ccc.vuln_management
	not vuln_management.violation with input as {
		"vulnerability_scans": [{
			"id": "scan-1",
			"asset_id": "vm-1",
			"critical_count": 0,
			"high_count": 0,
			"last_scan_date": "2025-01-01",
		}],
	}
}

# ── CCC-32 to CCC-38: Logs and Monitoring ────────────────────────────────────

test_ccc32_violation_logging_disabled if {
	import data.ccc.logs_monitoring
	logs_monitoring.violation with input as {
		"log_configs": [{"id": "lc-1", "enabled": false, "covers_ephi": true}],
		"audit_logs": [],
		"siem_config": [],
	}
}

test_ccc33_violation_short_retention if {
	import data.ccc.logs_monitoring
	logs_monitoring.violation with input as {
		"log_configs": [{"id": "lc-1", "enabled": true, "retention_days": 60, "tamper_proof": true}],
		"audit_logs": [],
		"siem_config": [],
	}
}

test_ccc34_violation_not_tamper_proof if {
	import data.ccc.logs_monitoring
	logs_monitoring.violation with input as {
		"log_configs": [{"id": "lc-1", "enabled": true, "retention_days": 365, "tamper_proof": false}],
		"audit_logs": [],
		"siem_config": [],
	}
}

test_ccc38_violation_no_siem if {
	import data.ccc.logs_monitoring
	logs_monitoring.violation with input as {
		"siem_config": [{"id": "siem-1", "enabled": false}],
		"log_configs": [],
		"audit_logs": [],
	}
}

test_ccc32_allow_compliant_logging if {
	import data.ccc.logs_monitoring
	not logs_monitoring.violation with input as {
		"log_configs": [{"id": "lc-1", "enabled": true, "retention_days": 365, "tamper_proof": true}],
		"audit_logs": [],
		"siem_config": [{"id": "siem-1", "enabled": true}],
	}
}

# ── CCC-40: Incident Management ──────────────────────────────────────────────

test_ccc40_violation_no_cst_notification if {
	import data.ccc.incident_management
	incident_management.violation with input as {
		"security_incidents": [{
			"id": "inc-1",
			"severity": "HIGH",
			"notified_cst": false,
			"status": "open",
		}],
	}
}

test_ccc40_allow_notified if {
	import data.ccc.incident_management
	not incident_management.violation with input as {
		"security_incidents": [{
			"id": "inc-1",
			"severity": "HIGH",
			"notified_cst": true,
			"status": "open",
		}],
	}
}

test_ccc40_allow_low_severity if {
	import data.ccc.incident_management
	not incident_management.violation with input as {
		"security_incidents": [{
			"id": "inc-2",
			"severity": "LOW",
			"notified_cst": false,
			"status": "open",
		}],
	}
}

# ── CCC-43: Web Application Security ─────────────────────────────────────────

test_ccc43_violation_no_waf if {
	import data.ccc.web_app_security
	web_app_security.violation with input as {
		"api_endpoints": [{
			"id": "ep-1",
			"public_facing": true,
			"waf_enabled": false,
			"tls_enforced": true,
		}],
	}
}

test_ccc43_violation_no_tls if {
	import data.ccc.web_app_security
	web_app_security.violation with input as {
		"api_endpoints": [{
			"id": "ep-1",
			"public_facing": true,
			"waf_enabled": true,
			"tls_enforced": false,
		}],
	}
}

test_ccc43_allow_compliant_endpoint if {
	import data.ccc.web_app_security
	not web_app_security.violation with input as {
		"api_endpoints": [{
			"id": "ep-1",
			"public_facing": true,
			"waf_enabled": true,
			"tls_enforced": true,
		}],
	}
}

test_ccc43_allow_internal_endpoint if {
	import data.ccc.web_app_security
	not web_app_security.violation with input as {
		"api_endpoints": [{
			"id": "ep-2",
			"public_facing": false,
			"waf_enabled": false,
			"tls_enforced": false,
		}],
	}
}

# ── CCC-44 to CCC-47: Key Management ─────────────────────────────────────────

test_ccc44_violation_no_rotation if {
	import data.ccc.key_management
	key_management.violation with input as {
		"encryption_keys": [{
			"id": "key-1",
			"rotation_enabled": false,
			"rotation_period_days": 365,
			"enabled": true,
			"has_access_policy": true,
		}],
	}
}

test_ccc45_violation_long_rotation_period if {
	import data.ccc.key_management
	key_management.violation with input as {
		"encryption_keys": [{
			"id": "key-1",
			"rotation_enabled": true,
			"rotation_period_days": 400,
			"enabled": true,
			"has_access_policy": true,
		}],
	}
}

test_ccc46_violation_no_access_policy if {
	import data.ccc.key_management
	key_management.violation with input as {
		"encryption_keys": [{
			"id": "key-1",
			"rotation_enabled": true,
			"rotation_period_days": 90,
			"enabled": true,
			"has_access_policy": false,
		}],
	}
}

test_ccc44_allow_compliant_key if {
	import data.ccc.key_management
	not key_management.violation with input as {
		"encryption_keys": [{
			"id": "key-1",
			"rotation_enabled": true,
			"rotation_period_days": 90,
			"enabled": true,
			"has_access_policy": true,
		}],
	}
}

# ── CCC-48 / CCC-49: System Development ──────────────────────────────────────

test_ccc48_violation_no_auto_updates if {
	import data.ccc.system_development
	system_development.violation with input as {
		"system_configs": [{
			"id": "vm-1",
			"auto_updates_enabled": false,
			"os_patched": true,
		}],
	}
}

test_ccc49_violation_not_patched if {
	import data.ccc.system_development
	system_development.violation with input as {
		"system_configs": [{
			"id": "vm-1",
			"auto_updates_enabled": true,
			"os_patched": false,
		}],
	}
}

test_ccc48_allow_compliant_system if {
	import data.ccc.system_development
	not system_development.violation with input as {
		"system_configs": [{
			"id": "vm-1",
			"auto_updates_enabled": true,
			"os_patched": true,
		}],
	}
}

# ── CCC-51: Storage Media ─────────────────────────────────────────────────────

test_ccc51_violation_unencrypted_storage if {
	import data.ccc.storage_media
	storage_media.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"type": "volume",
			"encryption_enabled": false,
			"contains_ephi": true,
		}],
	}
}

test_ccc51_allow_encrypted_storage if {
	import data.ccc.storage_media
	not storage_media.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"type": "volume",
			"encryption_enabled": true,
			"contains_ephi": true,
		}],
	}
}
