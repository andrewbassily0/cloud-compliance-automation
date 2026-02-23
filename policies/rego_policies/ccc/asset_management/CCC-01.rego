package ccc.asset_management

# Framework: CCC
# Control ID: CCC-01
# Policy Reference: 2-1 Asset Management
# Enforcement Mode: Both
# Evidence Type: CMDB / Cloud Provider APIs

violation if {
  asset := input.discovered_assets[_]
  not input.cmdb.assets[asset.id]
}
