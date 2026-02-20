#!/usr/bin/env python3.11
"""
Cloud API Evidence Collector
يجمع الأدلة من AWS/Azure/GCP APIs للضوابط التي تحتاج بيانات حية من Cloud Provider
"""
import json
import sys
import os
from pathlib import Path

# ملاحظة: هذا Collector يحتاج تثبيت boto3 للاتصال بـ AWS
# pip install boto3

def collect_aws_iam_evidence():
    """جمع أدلة IAM من AWS"""
    evidence = {
        'users': [],
        'roles': [],
        'policies': [],
        'mfa_devices': []
    }
    
    try:
        import boto3
        iam = boto3.client('iam')
        
        # جمع Users
        users_response = iam.list_users()
        for user in users_response.get('Users', []):
            username = user['UserName']
            
            # التحقق من MFA
            mfa_devices = iam.list_mfa_devices(UserName=username)
            has_mfa = len(mfa_devices.get('MFADevices', [])) > 0
            
            evidence['users'].append({
                'name': username,
                'mfa_enabled': has_mfa,
                'create_date': str(user.get('CreateDate', ''))
            })
        
        # جمع Roles
        roles_response = iam.list_roles()
        for role in roles_response.get('Roles', []):
            evidence['roles'].append({
                'name': role['RoleName'],
                'arn': role['Arn'],
                'is_privileged': 'Admin' in role['RoleName'] or 'PowerUser' in role['RoleName']
            })
        
        print(f"✅ AWS IAM: {len(evidence['users'])} users, {len(evidence['roles'])} roles")
        
    except ImportError:
        print("⚠️ boto3 غير مثبت. استخدم: pip install boto3")
        evidence['error'] = 'boto3_not_installed'
    except Exception as e:
        print(f"⚠️ خطأ في جمع أدلة AWS IAM: {e}")
        evidence['error'] = str(e)
    
    return evidence

def collect_aws_s3_evidence():
    """جمع أدلة S3 من AWS"""
    evidence = {
        'buckets': []
    }
    
    try:
        import boto3
        s3 = boto3.client('s3')
        
        # جمع Buckets
        buckets_response = s3.list_buckets()
        for bucket in buckets_response.get('Buckets', []):
            bucket_name = bucket['Name']
            
            # التحقق من التشفير
            try:
                encryption = s3.get_bucket_encryption(Bucket=bucket_name)
                encryption_enabled = True
                encryption_type = encryption['ServerSideEncryptionConfiguration']['Rules'][0]['ApplyServerSideEncryptionByDefault']['SSEAlgorithm']
            except:
                encryption_enabled = False
                encryption_type = None
            
            # التحقق من Versioning
            try:
                versioning = s3.get_bucket_versioning(Bucket=bucket_name)
                versioning_enabled = versioning.get('Status') == 'Enabled'
            except:
                versioning_enabled = False
            
            evidence['buckets'].append({
                'name': bucket_name,
                'encryption': {
                    'enabled': encryption_enabled,
                    'type': encryption_type
                },
                'versioning_enabled': versioning_enabled
            })
        
        print(f"✅ AWS S3: {len(evidence['buckets'])} buckets")
        
    except ImportError:
        print("⚠️ boto3 غير مثبت")
        evidence['error'] = 'boto3_not_installed'
    except Exception as e:
        print(f"⚠️ خطأ في جمع أدلة AWS S3: {e}")
        evidence['error'] = str(e)
    
    return evidence

def collect_aws_ec2_evidence():
    """جمع أدلة EC2 من AWS"""
    evidence = {
        'instances': [],
        'security_groups': [],
        'volumes': []
    }
    
    try:
        import boto3
        ec2 = boto3.client('ec2')
        
        # جمع Instances
        instances_response = ec2.describe_instances()
        for reservation in instances_response.get('Reservations', []):
            for instance in reservation.get('Instances', []):
                evidence['instances'].append({
                    'id': instance['InstanceId'],
                    'type': instance['InstanceType'],
                    'state': instance['State']['Name']
                })
        
        # جمع Security Groups
        sg_response = ec2.describe_security_groups()
        for sg in sg_response.get('SecurityGroups', []):
            ingress_rules = []
            for rule in sg.get('IpPermissions', []):
                for ip_range in rule.get('IpRanges', []):
                    ingress_rules.append({
                        'cidr': ip_range.get('CidrIp', ''),
                        'from_port': rule.get('FromPort', 0),
                        'to_port': rule.get('ToPort', 0),
                        'protocol': rule.get('IpProtocol', '')
                    })
            
            evidence['security_groups'].append({
                'id': sg['GroupId'],
                'name': sg['GroupName'],
                'ingress_rules': ingress_rules
            })
        
        # جمع EBS Volumes
        volumes_response = ec2.describe_volumes()
        for volume in volumes_response.get('Volumes', []):
            evidence['volumes'].append({
                'id': volume['VolumeId'],
                'encrypted': volume.get('Encrypted', False),
                'size': volume['Size']
            })
        
        print(f"✅ AWS EC2: {len(evidence['instances'])} instances, {len(evidence['security_groups'])} security groups")
        
    except ImportError:
        print("⚠️ boto3 غير مثبت")
        evidence['error'] = 'boto3_not_installed'
    except Exception as e:
        print(f"⚠️ خطأ في جمع أدلة AWS EC2: {e}")
        evidence['error'] = str(e)
    
    return evidence

def collect_aws_kms_evidence():
    """جمع أدلة KMS من AWS"""
    evidence = {
        'keys': []
    }
    
    try:
        import boto3
        kms = boto3.client('kms')
        
        # جمع Keys
        keys_response = kms.list_keys()
        for key in keys_response.get('Keys', []):
            key_id = key['KeyId']
            
            try:
                key_metadata = kms.describe_key(KeyId=key_id)
                key_info = key_metadata['KeyMetadata']
                
                # التحقق من Key Rotation
                try:
                    rotation_status = kms.get_key_rotation_status(KeyId=key_id)
                    rotation_enabled = rotation_status.get('KeyRotationEnabled', False)
                except:
                    rotation_enabled = False
                
                evidence['keys'].append({
                    'id': key_id,
                    'arn': key_info['Arn'],
                    'rotation_enabled': rotation_enabled,
                    'enabled': key_info.get('Enabled', False)
                })
            except:
                pass
        
        print(f"✅ AWS KMS: {len(evidence['keys'])} keys")
        
    except ImportError:
        print("⚠️ boto3 غير مثبت")
        evidence['error'] = 'boto3_not_installed'
    except Exception as e:
        print(f"⚠️ خطأ في جمع أدلة AWS KMS: {e}")
        evidence['error'] = str(e)
    
    return evidence

def collect_aws_cloudtrail_evidence():
    """جمع أدلة CloudTrail من AWS"""
    evidence = {
        'trails': []
    }
    
    try:
        import boto3
        cloudtrail = boto3.client('cloudtrail')
        
        # جمع Trails
        trails_response = cloudtrail.describe_trails()
        for trail in trails_response.get('trailList', []):
            evidence['trails'].append({
                'name': trail['Name'],
                'is_logging': trail.get('IsLogging', False),
                's3_bucket': trail.get('S3BucketName', ''),
                'is_multi_region': trail.get('IsMultiRegionTrail', False)
            })
        
        print(f"✅ AWS CloudTrail: {len(evidence['trails'])} trails")
        
    except ImportError:
        print("⚠️ boto3 غير مثبت")
        evidence['error'] = 'boto3_not_installed'
    except Exception as e:
        print(f"⚠️ خطأ في جمع أدلة AWS CloudTrail: {e}")
        evidence['error'] = str(e)
    
    return evidence

def collect_all_cloud_evidence(provider, output_path):
    """جمع جميع أدلة Cloud API"""
    print(f"☁️ جمع أدلة من Cloud Provider: {provider}")
    
    if provider.lower() == 'aws':
        evidence = {
            'provider': 'aws',
            'iam': collect_aws_iam_evidence(),
            's3': collect_aws_s3_evidence(),
            'ec2': collect_aws_ec2_evidence(),
            'kms': collect_aws_kms_evidence(),
            'cloudtrail': collect_aws_cloudtrail_evidence()
        }
    else:
        print(f"⚠️ Provider {provider} غير مدعوم حالياً")
        evidence = {
            'provider': provider,
            'error': 'unsupported_provider'
        }
    
    print(f"\n💾 حفظ الأدلة في: {output_path}")
    
    with open(output_path, 'w') as f:
        json.dump(evidence, f, indent=2)
    
    print(f"\n✅ تم جمع أدلة Cloud API بنجاح!")
    
    return evidence

if __name__ == '__main__':
    if len(sys.argv) < 3:
        print("Usage: python3 collect_cloud_api_evidence.py <provider> <output.json>")
        print("Providers: aws, azure, gcp")
        sys.exit(1)
    
    provider = sys.argv[1]
    output_path = sys.argv[2]
    
    collect_all_cloud_evidence(provider, output_path)
