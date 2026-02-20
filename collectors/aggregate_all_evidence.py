#!/usr/bin/env python3.11
"""
Master Evidence Aggregator
يدمج جميع الأدلة من المصادر الثلاثة (Static, Runtime, Cloud API) في ملف واحد
"""
import json
import sys
from pathlib import Path

def deep_merge(dict1, dict2):
    """دمج عميق لقاموسين"""
    result = dict1.copy()
    
    for key, value in dict2.items():
        if key in result:
            if isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = deep_merge(result[key], value)
            elif isinstance(result[key], list) and isinstance(value, list):
                result[key].extend(value)
            else:
                result[key] = value
        else:
            result[key] = value
    
    return result

def load_evidence_file(path):
    """تحميل ملف أدلة"""
    if not Path(path).exists():
        print(f"⚠️ الملف غير موجود: {path}")
        return {}
    
    try:
        with open(path) as f:
            return json.load(f)
    except Exception as e:
        print(f"⚠️ خطأ في قراءة {path}: {e}")
        return {}

def aggregate_evidence(static_path, runtime_path, cloud_path, output_path):
    """دمج جميع الأدلة"""
    print("=" * 60)
    print("دمج الأدلة من جميع المصادر")
    print("=" * 60)
    
    # تحميل الأدلة
    print(f"\n📖 قراءة الأدلة...")
    static_evidence = load_evidence_file(static_path)
    runtime_evidence = load_evidence_file(runtime_path)
    cloud_evidence = load_evidence_file(cloud_path)
    
    print(f"  - Static Evidence: {'✅' if static_evidence else '❌'}")
    print(f"  - Runtime Evidence: {'✅' if runtime_evidence else '❌'}")
    print(f"  - Cloud API Evidence: {'✅' if cloud_evidence else '❌'}")
    
    # دمج الأدلة
    print(f"\n🔄 دمج الأدلة...")
    
    # البداية بالأدلة الثابتة
    aggregated = static_evidence.copy()
    
    # دمج Runtime evidence
    aggregated = deep_merge(aggregated, runtime_evidence)
    
    # دمج Cloud API evidence
    if cloud_evidence and 'provider' in cloud_evidence:
        provider = cloud_evidence['provider']
        
        # دمج IAM
        if 'iam' in cloud_evidence and 'iam' in aggregated:
            if 'users' in cloud_evidence['iam']:
                aggregated['iam']['users'].extend(cloud_evidence['iam']['users'])
            if 'roles' in cloud_evidence['iam']:
                aggregated['iam']['roles'].extend(cloud_evidence['iam']['roles'])
        
        # دمج Storage
        if 's3' in cloud_evidence:
            if 'storage' not in aggregated:
                aggregated['storage'] = {}
            if 'buckets' in cloud_evidence['s3']:
                if 'buckets' not in aggregated['storage']:
                    aggregated['storage']['buckets'] = []
                aggregated['storage']['buckets'].extend(cloud_evidence['s3']['buckets'])
        
        # دمج EC2
        if 'ec2' in cloud_evidence:
            if 'network' not in aggregated:
                aggregated['network'] = {}
            if 'security_groups' in cloud_evidence['ec2']:
                aggregated['network']['security_groups'] = cloud_evidence['ec2']['security_groups']
            if 'volumes' in cloud_evidence['ec2']:
                if 'storage' not in aggregated:
                    aggregated['storage'] = {}
                if 'volumes' not in aggregated['storage']:
                    aggregated['storage']['volumes'] = []
                aggregated['storage']['volumes'].extend(cloud_evidence['ec2']['volumes'])
        
        # دمج KMS
        if 'kms' in cloud_evidence:
            if 'encryption' not in aggregated:
                aggregated['encryption'] = {}
            if 'keys' in cloud_evidence['kms']:
                if 'keys' not in aggregated['encryption']:
                    aggregated['encryption']['keys'] = []
                aggregated['encryption']['keys'].extend(cloud_evidence['kms']['keys'])
        
        # دمج CloudTrail
        if 'cloudtrail' in cloud_evidence:
            if 'logging' not in aggregated:
                aggregated['logging'] = {}
            if 'trails' in cloud_evidence['cloudtrail']:
                aggregated['logging']['cloudtrail'] = cloud_evidence['cloudtrail']['trails']
    
    # إضافة metadata
    aggregated['_metadata'] = {
        'sources': {
            'static': bool(static_evidence),
            'runtime': bool(runtime_evidence),
            'cloud_api': bool(cloud_evidence)
        },
        'timestamp': '2026-02-20T00:00:00Z',
        'version': '1.0'
    }
    
    # حفظ الأدلة المدمجة
    print(f"\n💾 حفظ الأدلة المدمجة في: {output_path}")
    
    with open(output_path, 'w') as f:
        json.dump(aggregated, f, indent=2)
    
    # طباعة الإحصائيات
    print(f"\n📊 إحصائيات الأدلة المدمجة:")
    
    if 'iam' in aggregated:
        print(f"  IAM:")
        print(f"    - Users: {len(aggregated['iam'].get('users', []))}")
        print(f"    - Roles: {len(aggregated['iam'].get('roles', []))}")
        print(f"    - Policies: {len(aggregated['iam'].get('policies', []))}")
    
    if 'network' in aggregated:
        print(f"  Network:")
        print(f"    - Ingress Rules: {len(aggregated['network'].get('ingress', []))}")
        print(f"    - Security Groups: {len(aggregated['network'].get('security_groups', []))}")
        print(f"    - VPCs: {len(aggregated['network'].get('vpcs', []))}")
    
    if 'storage' in aggregated:
        print(f"  Storage:")
        print(f"    - Buckets: {len(aggregated['storage'].get('buckets', []))}")
        print(f"    - Volumes: {len(aggregated['storage'].get('volumes', []))}")
        print(f"    - Databases: {len(aggregated['storage'].get('databases', []))}")
    
    if 'encryption' in aggregated:
        print(f"  Encryption:")
        print(f"    - Keys: {len(aggregated['encryption'].get('keys', []))}")
    
    if 'logging' in aggregated:
        print(f"  Logging:")
        print(f"    - Resources: {len(aggregated['logging'].get('resources', []))}")
        print(f"    - Configurations: {len(aggregated['logging'].get('configurations', []))}")
    
    if 'devices' in aggregated:
        print(f"  Devices: {len(aggregated.get('devices', []))}")
    
    if 'applications' in aggregated:
        print(f"  Applications: {len(aggregated.get('applications', []))}")
    
    print(f"\n✅ تم دمج جميع الأدلة بنجاح!")
    
    return aggregated

if __name__ == '__main__':
    if len(sys.argv) < 5:
        print("Usage: python3 aggregate_all_evidence.py <static.json> <runtime.json> <cloud.json> <output.json>")
        sys.exit(1)
    
    static_path = sys.argv[1]
    runtime_path = sys.argv[2]
    cloud_path = sys.argv[3]
    output_path = sys.argv[4]
    
    aggregate_evidence(static_path, runtime_path, cloud_path, output_path)
