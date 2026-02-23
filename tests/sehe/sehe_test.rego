package sehe_test

# ============================================================
# SeHE Technical Policies — Unit Tests
# Controls: SC-01 to SC-24
# Run with: opa test policies/rego_policies/sehe/ tests/sehe/ -v
# ============================================================

# ── SC-01 to SC-07: Information Security Policy ──────────────────────────────

test_sc01_violation_no_mfa if {
	import data.sehe.information_security
	information_security.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"ephi_access": true,
			"mfa_enabled": false,
		}],
	}
}

test_sc01_allow_mfa if {
	import data.sehe.information_security
	not information_security.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"ephi_access": true,
			"mfa_enabled": true,
		}],
	}
}

test_sc02_violation_unencrypted_ephi if {
	import data.sehe.information_security
	information_security.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"encryption_enabled": false,
			"contains_ephi": true,
		}],
		"iam_accounts": [],
	}
}

test_sc03_violation_no_audit_log if {
	import data.sehe.information_security
	information_security.violation with input as {
		"log_configs": [{"id": "lc-1", "enabled": false, "covers_ephi": true}],
		"iam_accounts": [],
		"encryption_configs": [],
	}
}

test_sc04_violation_open_firewall if {
	import data.sehe.information_security
	information_security.violation with input as {
		"firewall_rules": [{
			"id": "r-1",
			"source_cidr": "0.0.0.0/0",
			"ports": [22],
		}],
		"iam_accounts": [],
		"encryption_configs": [],
		"log_configs": [],
	}
}

test_sc05_violation_no_key_rotation if {
	import data.sehe.information_security
	information_security.violation with input as {
		"encryption_keys": [{
			"id": "key-1",
			"rotation_enabled": false,
			"rotation_period_days": 400,
		}],
		"iam_accounts": [],
		"encryption_configs": [],
		"log_configs": [],
		"firewall_rules": [],
	}
}

# ── SC-08 to SC-13: Authentication Policy ────────────────────────────────────

test_sc08_violation_emergency_not_logged if {
	import data.sehe.authentication
	authentication.violation with input as {
		"access_events": [{
			"id": "ev-1",
			"type": "emergency_access",
			"logged": false,
		}],
	}
}

test_sc08_allow_emergency_logged if {
	import data.sehe.authentication
	not authentication.violation with input as {
		"access_events": [{
			"id": "ev-1",
			"type": "emergency_access",
			"logged": true,
		}],
	}
}

test_sc09_violation_no_mfa_ephi if {
	import data.sehe.authentication
	authentication.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"ephi_access": true,
			"mfa_enabled": false,
		}],
		"access_events": [],
	}
}

test_sc10_allow_mfa_enabled if {
	import data.sehe.authentication
	not authentication.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"ephi_access": true,
			"mfa_enabled": true,
		}],
		"access_events": [],
	}
}

# ── SC-14 to SC-17: Audit Policy ─────────────────────────────────────────────

test_sc14_violation_no_audit_on_ephi if {
	import data.sehe.audit
	audit.violation with input as {
		"access_events": [{
			"id": "ev-1",
			"contains_ephi": true,
			"logged": false,
		}],
		"audit_logs": [],
		"log_configs": [],
	}
}

test_sc14_allow_audit_logged if {
	import data.sehe.audit
	not audit.violation with input as {
		"access_events": [{
			"id": "ev-1",
			"contains_ephi": true,
			"logged": true,
		}],
		"audit_logs": [{"id": "ev-1", "logged": true}],
		"log_configs": [{"id": "lc-1", "enabled": true, "retention_days": 2200, "tamper_proof": true}],
	}
}

test_sc15_violation_short_retention if {
	import data.sehe.audit
	audit.violation with input as {
		"log_configs": [{"id": "lc-1", "enabled": true, "retention_days": 180, "tamper_proof": true}],
		"access_events": [],
		"audit_logs": [],
	}
}

test_sc16_violation_tamper_not_protected if {
	import data.sehe.audit
	audit.violation with input as {
		"log_configs": [{"id": "lc-1", "enabled": true, "retention_days": 2200, "tamper_proof": false}],
		"access_events": [],
		"audit_logs": [],
	}
}

test_sc17_violation_logging_disabled if {
	import data.sehe.audit
	audit.violation with input as {
		"log_configs": [{"id": "lc-1", "enabled": false, "covers_ephi": true}],
		"access_events": [],
		"audit_logs": [],
	}
}

# ── SC-18 to SC-19: Identity Management Policy ───────────────────────────────

test_sc18_violation_no_mfa if {
	import data.sehe.identity_management
	identity_management.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"ephi_access": true,
			"mfa_enabled": false,
		}],
	}
}

test_sc19_violation_privileged_no_review if {
	import data.sehe.identity_management
	identity_management.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"ephi_access": true,
			"mfa_enabled": true,
			"privileged": true,
			"last_reviewed": "",
		}],
	}
}

test_sc18_allow if {
	import data.sehe.identity_management
	not identity_management.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"ephi_access": true,
			"mfa_enabled": true,
			"privileged": false,
		}],
	}
}

# ── SC-20 to SC-22: Consent and Access Control Policy ────────────────────────

test_sc20_violation_unauthorized_resource if {
	import data.sehe.consent_access_control
	consent_access_control.violation with input as {
		"access_requests": [{
			"id": "req-1",
			"user": {"id": "u1", "role_id": "r1"},
			"resource": "confidential_records",
		}],
		"roles": {"r1": {"allowed_resources": ["public_records"]}},
		"consent_records": [],
		"access_events": [],
	}
}

test_sc20_allow_authorized if {
	import data.sehe.consent_access_control
	not consent_access_control.violation with input as {
		"access_requests": [{
			"id": "req-1",
			"user": {"id": "u1", "role_id": "r1"},
			"resource": "patient_records",
		}],
		"roles": {"r1": {"allowed_resources": ["patient_records"]}},
		"consent_records": [],
		"access_events": [],
	}
}

test_sc21_violation_no_consent if {
	import data.sehe.consent_access_control
	consent_access_control.violation with input as {
		"access_events": [{
			"id": "ev-1",
			"contains_ephi": true,
			"consent_verified": false,
		}],
		"access_requests": [],
		"roles": {},
		"consent_records": [],
	}
}

test_sc22_violation_revoked_consent if {
	import data.sehe.consent_access_control
	consent_access_control.violation with input as {
		"consent_records": [{
			"id": "cr-1",
			"patient_id": "p1",
			"revoked": true,
			"status": "revoked",
		}],
		"access_events": [],
		"access_requests": [],
		"roles": {},
	}
}

# ── SC-23 to SC-24: Breach Notification Policy ───────────────────────────────

test_sc23_violation_no_notification if {
	import data.sehe.breach_notification
	breach_notification.violation with input as {
		"breach_events": [{
			"id": "b-1",
			"notification_sent": false,
			"detected_at": "2025-01-01T00:00:00Z",
			"notified_at": "",
			"affected_records": 600,
		}],
	}
}

test_sc23_allow_notified if {
	import data.sehe.breach_notification
	not breach_notification.violation with input as {
		"breach_events": [{
			"id": "b-1",
			"notification_sent": true,
			"detected_at": "2025-01-01T00:00:00Z",
			"notified_at": "2025-01-05T00:00:00Z",
			"affected_records": 600,
		}],
	}
}

test_sc24_violation_small_breach_not_notified if {
	import data.sehe.breach_notification
	breach_notification.violation with input as {
		"breach_events": [{
			"id": "b-2",
			"notification_sent": false,
			"affected_records": 50,
			"detected_at": "2025-01-01T00:00:00Z",
			"notified_at": "",
		}],
	}
}
