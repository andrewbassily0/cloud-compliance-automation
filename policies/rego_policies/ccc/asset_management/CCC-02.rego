package ccc.asset_management
import future.keywords

# Framework: CCC
# Control ID: CCC-02
# Policy Reference: 2-1 Asset Management
# Enforcement Mode: IaC
# Evidence Type: CMDB

deny contains {"msg": "CCC-02 violation detected", "metadata": {"id": "CCC-02"}} if {
  asset := input.cmdb.assets[_]
  not asset.owner
}
