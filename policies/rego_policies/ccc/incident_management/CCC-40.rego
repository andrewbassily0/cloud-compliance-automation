package ccc.incident_management

# Framework: CCC
# Control ID: CCC-40
# Policy Reference: 2-12 Cybersecurity Incident and Threat Management
# Enforcement Mode: Runtime
# Evidence Type: Incident Management System

default sla_hours := 1
violation if {
  inc := input.incidents[_]
  inc.impacts_customer == true
  hours := (inc.customer_notified_ts - inc.confirmed_ts) / 3600000000000
  hours > sla_hours
}
