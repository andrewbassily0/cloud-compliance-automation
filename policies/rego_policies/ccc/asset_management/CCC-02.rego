package ccc.asset_management

# Framework: CCC
# Control ID: CCC-02
# Policy Reference: 2-1 Asset Management
# Enforcement Mode: IaC
# Evidence Type: CMDB

violation if {
  asset := input.cmdb.assets[_]
  not asset.owner
}
