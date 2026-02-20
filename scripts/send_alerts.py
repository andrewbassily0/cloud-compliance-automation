#!/usr/bin/env python3
"""
Alert Notification System
يرسل تنبيهات عند فشل الامتثال أو اكتشاف انتهاكات حرجة
"""
import json
import sys
import os
from pathlib import Path
from datetime import datetime

def load_compliance_results(results_path):
    """تحميل نتائج الامتثال"""
    with open(results_path) as f:
        return json.load(f)

def analyze_results(results):
    """تحليل النتائج واستخراج المعلومات المهمة"""
    stats = results['statistics']
    controls = results['controls']
    
    # الانتهاكات الحرجة
    critical_violations = [
        c for c in controls 
        if c['status'] == 'fail' and c['severity'] == 'critical'
    ]
    
    # الانتهاكات العالية
    high_violations = [
        c for c in controls 
        if c['status'] == 'fail' and c['severity'] == 'high'
    ]
    
    return {
        'overall_compliance': stats['overall_compliance'],
        'total_controls': stats['total_controls'],
        'passed': stats['passed'],
        'failed': stats['failed'],
        'critical_violations': critical_violations,
        'high_violations': high_violations,
        'evaluated_at': results['evaluated_at']
    }

def should_send_alert(analysis, threshold=70):
    """تحديد ما إذا كان يجب إرسال تنبيه"""
    # إرسال تنبيه إذا:
    # 1. الامتثال أقل من العتبة
    # 2. يوجد انتهاكات حرجة
    # 3. يوجد أكثر من 5 انتهاكات عالية
    
    if analysis['overall_compliance'] < threshold:
        return True, f"Compliance below threshold ({analysis['overall_compliance']}% < {threshold}%)"
    
    if len(analysis['critical_violations']) > 0:
        return True, f"{len(analysis['critical_violations'])} critical violation(s) detected"
    
    if len(analysis['high_violations']) > 5:
        return True, f"{len(analysis['high_violations'])} high severity violations detected"
    
    return False, "All checks passed"

def format_slack_message(analysis, reason):
    """تنسيق رسالة Slack"""
    compliance = analysis['overall_compliance']
    color = "danger" if compliance < 70 else "warning" if compliance < 80 else "good"
    
    critical_text = "\n".join([
        f"• {v['rule_id']}: {v['control_text']}"
        for v in analysis['critical_violations'][:5]
    ]) if analysis['critical_violations'] else "None"
    
    message = {
        "attachments": [
            {
                "color": color,
                "title": "🛡️ ZT Saudi Security Controls - Compliance Alert",
                "fields": [
                    {
                        "title": "Overall Compliance",
                        "value": f"{compliance}%",
                        "short": True
                    },
                    {
                        "title": "Status",
                        "value": f"✅ {analysis['passed']} Passed | ❌ {analysis['failed']} Failed",
                        "short": True
                    },
                    {
                        "title": "Alert Reason",
                        "value": reason,
                        "short": False
                    },
                    {
                        "title": "Critical Violations",
                        "value": critical_text,
                        "short": False
                    },
                    {
                        "title": "Evaluated At",
                        "value": analysis['evaluated_at'],
                        "short": False
                    }
                ]
            }
        ]
    }
    
    return message

def format_email_message(analysis, reason):
    """تنسيق رسالة Email"""
    compliance = analysis['overall_compliance']
    
    critical_list = "\n".join([
        f"  - {v['rule_id']}: {v['control_text']}"
        for v in analysis['critical_violations']
    ]) if analysis['critical_violations'] else "  None"
    
    high_list = "\n".join([
        f"  - {v['rule_id']}: {v['control_text']}"
        for v in analysis['high_violations'][:10]
    ]) if analysis['high_violations'] else "  None"
    
    message = f"""
Subject: 🛡️ ZT Saudi Security Controls - Compliance Alert

Dear Security Team,

This is an automated alert from the ZT Saudi Security Controls compliance monitoring system.

ALERT REASON:
{reason}

COMPLIANCE SUMMARY:
- Overall Compliance: {compliance}%
- Total Controls: {analysis['total_controls']}
- Passed: {analysis['passed']}
- Failed: {analysis['failed']}

CRITICAL VIOLATIONS ({len(analysis['critical_violations'])}):
{critical_list}

HIGH SEVERITY VIOLATIONS ({len(analysis['high_violations'])}):
{high_list}

EVALUATED AT:
{analysis['evaluated_at']}

Please review the compliance dashboard for detailed information and take necessary actions.

Dashboard: http://localhost:5000

---
This is an automated message from ZT Saudi Security Controls Monitoring System.
"""
    
    return message

def send_to_slack(message, webhook_url):
    """إرسال إلى Slack"""
    import requests
    
    try:
        response = requests.post(webhook_url, json=message)
        if response.status_code == 200:
            print("✅ Alert sent to Slack successfully")
            return True
        else:
            print(f"❌ Failed to send to Slack: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Error sending to Slack: {e}")
        return False

def send_email(message, smtp_config):
    """إرسال عبر Email"""
    import smtplib
    from email.mime.text import MIMEText
    
    try:
        msg = MIMEText(message)
        msg['Subject'] = '🛡️ ZT Saudi Security Controls - Compliance Alert'
        msg['From'] = smtp_config['from']
        msg['To'] = smtp_config['to']
        
        with smtplib.SMTP(smtp_config['server'], smtp_config['port']) as server:
            if smtp_config.get('use_tls'):
                server.starttls()
            if smtp_config.get('username'):
                server.login(smtp_config['username'], smtp_config['password'])
            server.send_message(msg)
        
        print("✅ Alert sent via email successfully")
        return True
    
    except Exception as e:
        print(f"❌ Error sending email: {e}")
        return False

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 send_alerts.py <compliance_results.json>")
        sys.exit(1)
    
    results_path = sys.argv[1]
    
    print("=" * 60)
    print("Alert Notification System")
    print("=" * 60)
    
    # تحميل النتائج
    print(f"\n📖 Loading results from: {results_path}")
    results = load_compliance_results(results_path)
    
    # تحليل النتائج
    print("🔍 Analyzing results...")
    analysis = analyze_results(results)
    
    print(f"\n📊 Compliance Summary:")
    print(f"  - Overall: {analysis['overall_compliance']}%")
    print(f"  - Passed: {analysis['passed']}")
    print(f"  - Failed: {analysis['failed']}")
    print(f"  - Critical Violations: {len(analysis['critical_violations'])}")
    print(f"  - High Violations: {len(analysis['high_violations'])}")
    
    # تحديد ما إذا كان يجب إرسال تنبيه
    should_alert, reason = should_send_alert(analysis)
    
    if not should_alert:
        print(f"\n✅ {reason}")
        print("No alert needed.")
        return
    
    print(f"\n⚠️ Alert triggered: {reason}")
    
    # تنسيق الرسائل
    slack_message = format_slack_message(analysis, reason)
    email_message = format_email_message(analysis, reason)
    
    # إرسال التنبيهات
    print("\n📤 Sending alerts...")
    
    # Slack
    slack_webhook = os.environ.get('SLACK_WEBHOOK_URL')
    if slack_webhook:
        send_to_slack(slack_message, slack_webhook)
    else:
        print("⚠️ SLACK_WEBHOOK_URL not set, skipping Slack notification")
        print("\nSlack message preview:")
        print(json.dumps(slack_message, indent=2))
    
    # Email
    smtp_config = {
        'server': os.environ.get('SMTP_SERVER', 'smtp.gmail.com'),
        'port': int(os.environ.get('SMTP_PORT', 587)),
        'from': os.environ.get('SMTP_FROM', 'alerts@example.com'),
        'to': os.environ.get('SMTP_TO', 'security-team@example.com'),
        'username': os.environ.get('SMTP_USERNAME'),
        'password': os.environ.get('SMTP_PASSWORD'),
        'use_tls': True
    }
    
    if smtp_config['username'] and smtp_config['password']:
        send_email(email_message, smtp_config)
    else:
        print("⚠️ SMTP credentials not set, skipping email notification")
        print("\nEmail message preview:")
        print(email_message)
    
    print("\n" + "=" * 60)
    print("✅ Alert processing complete")
    print("=" * 60)

if __name__ == '__main__':
    main()
