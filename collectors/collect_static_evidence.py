#!/usr/bin/env python3.11
"""
Enhanced Static Evidence Collector
يجمع الأدلة من Terraform Plan و Checkov لتغطية جميع الضوابط
"""
import json
import sys
from pathlib import Path

def extract_iam_evidence(tfplan):
    """استخراج أدلة IAM من Terraform Plan"""
    iam_evidence = {
        'users': [],
        'roles': [],
        'policies': [],
        'identity_providers': []
    }
    
    if 'planned_values' not in tfplan:
        return iam_evidence
    
    root_module = tfplan['planned_values'].get('root_module', {})
    resources = root_module.get('resources', [])
    
    for resource in resources:
        resource_type = resource.get('type', '')
        values = resource.get('values', {})
        name = resource.get('name', 'unknown')
        
        # IAM Users
        if resource_type == 'aws_iam_user':
            iam_evidence['users'].append({
                'name': name,
                'least_privilege_enforced': False,  # يحتاج تحليل أعمق
                'mfa_enforced': False
            })
        
        # IAM Roles
        elif resource_type == 'aws_iam_role':
            iam_evidence['roles'].append({
                'name': name,
                'is_privileged': 'admin' in name.lower() or 'privileged' in name.lower(),
                'mfa_enforced': False,
                'approval_required': False
            })
        
        # IAM Policies
        elif resource_type == 'aws_iam_policy':
            policy_doc = values.get('policy', '{}')
            iam_evidence['policies'].append({
                'name': name,
                'document': policy_doc
            })
        
        # Identity Providers (for SSO)
        elif resource_type in ['aws_iam_saml_provider', 'aws_iam_openid_connect_provider']:
            iam_evidence['identity_providers'].append({
                'name': name,
                'sso_enabled': True,
                'type': resource_type
            })
    
    return iam_evidence

def extract_network_evidence(tfplan):
    """استخراج أدلة Network من Terraform Plan"""
    network_evidence = {
        'ingress': [],
        'egress': [],
        'vpcs': [],
        'subnets': [],
        'endpoints': [],
        'resources': []
    }
    
    if 'planned_values' not in tfplan:
        return network_evidence
    
    root_module = tfplan['planned_values'].get('root_module', {})
    resources = root_module.get('resources', [])
    
    for resource in resources:
        resource_type = resource.get('type', '')
        values = resource.get('values', {})
        name = resource.get('name', 'unknown')
        
        # Security Groups
        if resource_type == 'aws_security_group':
            ingress_rules = values.get('ingress', [])
            for rule in ingress_rules:
                network_evidence['ingress'].append({
                    'name': f"{name}-ingress",
                    'cidr_block': rule.get('cidr_blocks', ['0.0.0.0/0'])[0] if rule.get('cidr_blocks') else '0.0.0.0/0',
                    'port': rule.get('from_port', 0),
                    'protocol': rule.get('protocol', 'tcp')
                })
        
        # VPCs
        elif resource_type == 'aws_vpc':
            network_evidence['vpcs'].append({
                'name': name,
                'cidr': values.get('cidr_block', ''),
                'enable_dns': values.get('enable_dns_support', False)
            })
        
        # Load Balancers
        elif resource_type in ['aws_lb', 'aws_alb', 'aws_elb']:
            network_evidence['resources'].append({
                'name': name,
                'type': 'web_application',
                'waf_enabled': False  # يحتاج تحقق إضافي
            })
        
        # Endpoints
        elif resource_type == 'aws_api_gateway_rest_api':
            network_evidence['endpoints'].append({
                'name': name,
                'tls_enabled': True,  # افتراضي في API Gateway
                'type': 'api_gateway'
            })
    
    return network_evidence

def extract_storage_evidence(tfplan):
    """استخراج أدلة Storage من Terraform Plan"""
    storage_evidence = {
        'buckets': [],
        'volumes': [],
        'databases': []
    }
    
    if 'planned_values' not in tfplan:
        return storage_evidence
    
    root_module = tfplan['planned_values'].get('root_module', {})
    resources = root_module.get('resources', [])
    
    for resource in resources:
        resource_type = resource.get('type', '')
        values = resource.get('values', {})
        name = resource.get('name', 'unknown')
        
        # S3 Buckets
        if resource_type == 'aws_s3_bucket':
            storage_evidence['buckets'].append({
                'name': name,
                'encryption': {
                    'enabled': False  # يحتاج تحقق من aws_s3_bucket_server_side_encryption_configuration
                }
            })
        
        # EBS Volumes
        elif resource_type == 'aws_ebs_volume':
            storage_evidence['volumes'].append({
                'name': name,
                'encrypted': values.get('encrypted', False),
                'kms_key_id': values.get('kms_key_id', None)
            })
        
        # RDS Databases
        elif resource_type == 'aws_db_instance':
            storage_evidence['databases'].append({
                'name': name,
                'encrypted': values.get('storage_encrypted', False),
                'backup_enabled': values.get('backup_retention_period', 0) > 0
            })
    
    return storage_evidence

def extract_encryption_evidence(tfplan):
    """استخراج أدلة Encryption من Terraform Plan"""
    encryption_evidence = {
        'keys': []
    }
    
    if 'planned_values' not in tfplan:
        return encryption_evidence
    
    root_module = tfplan['planned_values'].get('root_module', {})
    resources = root_module.get('resources', [])
    
    for resource in resources:
        resource_type = resource.get('type', '')
        values = resource.get('values', {})
        name = resource.get('name', 'unknown')
        
        # KMS Keys
        if resource_type == 'aws_kms_key':
            encryption_evidence['keys'].append({
                'name': name,
                'rotation_enabled': values.get('enable_key_rotation', False),
                'description': values.get('description', '')
            })
    
    return encryption_evidence

def extract_logging_evidence(tfplan):
    """استخراج أدلة Logging من Terraform Plan"""
    logging_evidence = {
        'resources': [],
        'configurations': []
    }
    
    if 'planned_values' not in tfplan:
        return logging_evidence
    
    root_module = tfplan['planned_values'].get('root_module', {})
    resources = root_module.get('resources', [])
    
    for resource in resources:
        resource_type = resource.get('type', '')
        values = resource.get('values', {})
        name = resource.get('name', 'unknown')
        
        # CloudWatch Logs
        if resource_type == 'aws_cloudwatch_log_group':
            logging_evidence['resources'].append({
                'name': name,
                'audit_logging_enabled': True,
                'retention_days': values.get('retention_in_days', 0)
            })
        
        # CloudTrail
        elif resource_type == 'aws_cloudtrail':
            logging_evidence['configurations'].append({
                'name': name,
                'centralized_logging': True,
                'enabled': values.get('enable_logging', True)
            })
    
    return logging_evidence

def collect_static_evidence(tfplan_path, output_path):
    """جمع جميع الأدلة الثابتة"""
    print(f"📖 قراءة Terraform Plan من: {tfplan_path}")
    
    with open(tfplan_path) as f:
        tfplan = json.load(f)
    
    print("🔍 استخراج الأدلة...")
    
    evidence = {
        'iam': extract_iam_evidence(tfplan),
        'network': extract_network_evidence(tfplan),
        'storage': extract_storage_evidence(tfplan),
        'encryption': extract_encryption_evidence(tfplan),
        'logging': extract_logging_evidence(tfplan),
        'devices': [],  # يحتاج Runtime evidence
        'applications': [],  # يحتاج Runtime evidence
        'systems': [],  # يحتاج Runtime evidence
        'resources': []  # عام
    }
    
    print(f"💾 حفظ الأدلة في: {output_path}")
    
    with open(output_path, 'w') as f:
        json.dump(evidence, f, indent=2)
    
    # طباعة الإحصائيات
    print(f"\n📊 الإحصائيات:")
    print(f"  - IAM Users: {len(evidence['iam']['users'])}")
    print(f"  - IAM Roles: {len(evidence['iam']['roles'])}")
    print(f"  - Network Ingress Rules: {len(evidence['network']['ingress'])}")
    print(f"  - Storage Buckets: {len(evidence['storage']['buckets'])}")
    print(f"  - Encryption Keys: {len(evidence['encryption']['keys'])}")
    print(f"  - Logging Resources: {len(evidence['logging']['resources'])}")
    
    print(f"\n✅ تم جمع الأدلة الثابتة بنجاح!")
    
    return evidence

if __name__ == '__main__':
    if len(sys.argv) < 3:
        print("Usage: python3 collect_static_evidence.py <tfplan.json> <output.json>")
        sys.exit(1)
    
    tfplan_path = sys.argv[1]
    output_path = sys.argv[2]
    
    collect_static_evidence(tfplan_path, output_path)
