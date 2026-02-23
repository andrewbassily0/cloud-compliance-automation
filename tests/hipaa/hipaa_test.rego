package hipaa_test

# ============================================================
# HIPAA §164.312 Technical Safeguards — Unit Tests
# Controls: TC-01 to TC-14
# Run with: opa test policies/rego_policies/hipaa/ tests/hipaa/ -v
# ============================================================

# ── TC-01: Access Control – no user.id on ePHI resource ─────────────────────
test_tc01_violation if {
	import data.hipaa.access_control
	access_control.violation with input as {
		"access_logs": [{
			"id": "ev-1",
			"resource": {"contains_ephi": true},
			"user": {"id": null},
		}],
	}
}

test_tc01_allow if {
	import data.hipaa.access_control
	not access_control.violation with input as {
		"access_logs": [{
			"id": "ev-1",
			"resource": {"contains_ephi": true},
			"user": {"id": "u1"},
		}],
	}
}

test_tc01_allow_no_ephi if {
	import data.hipaa.access_control
	not access_control.violation with input as {
		"access_logs": [{
			"id": "ev-2",
			"resource": {"contains_ephi": false},
			"user": {"id": null},
		}],
	}
}

# ── TC-02: Unique User Identification ────────────────────────────────────────
test_tc02_violation if {
	import data.hipaa.access_control
	access_control.violation with input as {
		"iam_accounts": [{
			"id": "u1",
			"username": "shared_account",
			"ephi_access": true,
			"mfa_enabled": true,
		}],
		"access_logs": [],
	}
}

# ── TC-03: Automatic Logoff ───────────────────────────────────────────────────
test_tc03_violation if {
	import data.hipaa.access_control
	access_control.violation with input as {
		"access_logs": [{
			"id": "ev-1",
			"resource": {"contains_ephi": true},
			"user": {"id": "u1"},
			"session": {
				"timeout_configured": false,
				"timeout_minutes": 0,
				"authenticated": true,
			},
		}],
	}
}

test_tc03_allow if {
	import data.hipaa.access_control
	not access_control.violation with input as {
		"access_logs": [{
			"id": "ev-1",
			"resource": {"contains_ephi": true},
			"user": {"id": "u1"},
			"session": {
				"timeout_configured": true,
				"timeout_minutes": 15,
				"authenticated": true,
			},
		}],
	}
}

# ── TC-04: Encryption / Decryption ───────────────────────────────────────────
test_tc04_violation if {
	import data.hipaa.access_control
	access_control.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"encryption_enabled": false,
			"contains_ephi": true,
		}],
		"access_logs": [],
	}
}

test_tc04_allow if {
	import data.hipaa.access_control
	not access_control.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"encryption_enabled": true,
			"contains_ephi": true,
		}],
		"access_logs": [],
	}
}

# ── TC-05: Audit Controls – no audit log for ePHI access ─────────────────────
test_tc05_violation if {
	import data.hipaa.audit_controls
	audit_controls.violation with input as {
		"access_logs": [{
			"id": "ev-1",
			"resource": {"contains_ephi": true},
			"user": {"id": "u1"},
		}],
		"audit_logs": [],
	}
}

test_tc05_allow if {
	import data.hipaa.audit_controls
	not audit_controls.violation with input as {
		"access_logs": [{
			"id": "ev-1",
			"resource": {"contains_ephi": true},
			"user": {"id": "u1"},
		}],
		"audit_logs": [{"id": "ev-1", "logged": true}],
	}
}

# ── TC-06: Audit Log Retention < 6 years ─────────────────────────────────────
test_tc06_violation if {
	import data.hipaa.audit_controls
	audit_controls.violation with input as {
		"log_configs": [{"id": "lc-1", "retention_days": 365, "enabled": true}],
		"access_logs": [],
		"audit_logs": [],
	}
}

test_tc06_allow if {
	import data.hipaa.audit_controls
	not audit_controls.violation with input as {
		"log_configs": [{"id": "lc-1", "retention_days": 2200, "enabled": true}],
		"access_logs": [],
		"audit_logs": [],
	}
}

# ── TC-07: Audit Log Tampering ────────────────────────────────────────────────
test_tc07_violation if {
	import data.hipaa.audit_controls
	audit_controls.violation with input as {
		"log_configs": [{"id": "lc-1", "tamper_proof": false, "enabled": true, "retention_days": 2200}],
		"access_logs": [],
		"audit_logs": [],
	}
}

# ── TC-08: Audit Log Disabled ────────────────────────────────────────────────
test_tc08_violation if {
	import data.hipaa.audit_controls
	audit_controls.violation with input as {
		"log_configs": [{"id": "lc-1", "enabled": false, "covers_ephi": true}],
		"access_logs": [],
		"audit_logs": [],
	}
}

# ── TC-09: Integrity – ePHI volume not encrypted ─────────────────────────────
test_tc09_violation if {
	import data.hipaa.integrity
	integrity.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"encryption_enabled": false,
			"contains_ephi": true,
		}],
	}
}

test_tc09_allow if {
	import data.hipaa.integrity
	not integrity.violation with input as {
		"encryption_configs": [{
			"id": "vol-1",
			"encryption_enabled": true,
			"contains_ephi": true,
		}],
	}
}

# ── TC-10: Authenticate ePHI – checksum/hash not configured ──────────────────
test_tc10_violation if {
	import data.hipaa.integrity
	integrity.violation with input as {
		"encryption_configs": [{
			"id": "db-1",
			"type": "database",
			"encryption_enabled": false,
			"contains_ephi": true,
			"algorithm": "",
		}],
	}
}

# ── TC-11: Person/Entity Authentication – unauthenticated ePHI request ───────
test_tc11_violation if {
	import data.hipaa.authentication
	authentication.violation with input as {
		"http_requests": [{
			"id": "req-1",
			"resource": {"contains_ephi": true},
			"session": {"authenticated": false},
		}],
	}
}

test_tc11_allow if {
	import data.hipaa.authentication
	not authentication.violation with input as {
		"http_requests": [{
			"id": "req-1",
			"resource": {"contains_ephi": true},
			"session": {"authenticated": true},
		}],
	}
}

test_tc11_allow_no_ephi if {
	import data.hipaa.authentication
	not authentication.violation with input as {
		"http_requests": [{
			"id": "req-1",
			"resource": {"contains_ephi": false},
			"session": {"authenticated": false},
		}],
	}
}

# ── TC-12: Transmission Security – TLS not enabled ───────────────────────────
test_tc12_violation if {
	import data.hipaa.transmission_security
	transmission_security.violation with input as {
		"http_requests": [{
			"id": "req-1",
			"resource": {"contains_ephi": true},
			"tls": {"enabled": false, "version": ""},
		}],
	}
}

test_tc12_allow if {
	import data.hipaa.transmission_security
	not transmission_security.violation with input as {
		"http_requests": [{
			"id": "req-1",
			"resource": {"contains_ephi": true},
			"tls": {"enabled": true, "version": "TLSv1.2"},
		}],
	}
}

# ── TC-13: Transmission Security – TLS version too old ───────────────────────
test_tc13_violation if {
	import data.hipaa.transmission_security
	transmission_security.violation with input as {
		"http_requests": [{
			"id": "req-1",
			"resource": {"contains_ephi": true},
			"tls": {"enabled": true, "version": "TLSv1.0"},
		}],
	}
}

# ── TC-14: Encryption at Rest ─────────────────────────────────────────────────
test_tc14_violation if {
	import data.hipaa.transmission_security
	transmission_security.violation with input as {
		"encryption_configs": [{
			"id": "bucket-1",
			"encryption_enabled": false,
			"contains_ephi": true,
		}],
		"http_requests": [],
	}
}

test_tc14_allow if {
	import data.hipaa.transmission_security
	not transmission_security.violation with input as {
		"encryption_configs": [{
			"id": "bucket-1",
			"encryption_enabled": true,
			"contains_ephi": true,
		}],
		"http_requests": [],
	}
}
