package ccc.asset_management
import future.keywords

# Framework: CCC
# Control ID: CCC-01
# Policy Reference: 2-1 Asset Management
# Enforcement Mode: Both
# Evidence Type: CMDB / Cloud Provider APIs

deny contains {"msg": "CCC-01 violation detected", "metadata": {"id": "CCC-01"}} if {
  asset := input.discovered_assets[_]
  not input.cmdb.assets[asset.id]
}
