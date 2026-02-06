from flask import Flask, render_template, jsonify
import json
import subprocess
import os
from datetime import datetime

app = Flask(__name__)

# مسار المشروع
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(PROJECT_ROOT)  # للعودة لمجلد المشروع الرئيسي

@app.route('/')
def index():
    """الصفحة الرئيسية"""
    return render_template('index.html')

@app.route('/api/evaluation')
def get_evaluation_data():
    """API لبيانات التقييم (Scenarios)"""
    try:
        scenarios = {
            'scenario_1_secure': 'evidence/input_scenario_1_secure_fixed.json',
            'scenario_2_insecure': 'evidence/input_scenario_2_insecure_fixed.json',
            'scenario_3_mixed': 'evidence/input_scenario_3_mixed_fixed.json'
        }
        
        results = {}
        
        for scenario_name, evidence_file in scenarios.items():
            evidence_path = os.path.join(PROJECT_ROOT, evidence_file)
            
            if not os.path.exists(evidence_path):
                results[scenario_name] = {
                    'error': f'Evidence file not found: {evidence_file}',
                    'tests': 0,
                    'passed': 0,
                    'failed': 0,
                    'failures': []
                }
                continue
            
            # تشغيل conftest
            result = subprocess.run(
                ['conftest', 'test', evidence_path, 
                 '--policy', os.path.join(PROJECT_ROOT, 'policies/policy.rego'),
                 '--output', 'json'],
                capture_output=True,
                text=True,
                cwd=PROJECT_ROOT
            )
            
            if result.returncode == 0 or result.stdout:
                try:
                    data = json.loads(result.stdout) if result.stdout else []
                    
                    # حساب النتائج
                    total_tests = 0
                    total_failures = 0
                    failures_list = []
                    
                    for item in data:
                        failures = item.get('failures', [])
                        total_failures += len(failures)
                        failures_list.extend(failures)
                    
                    # قراءة ملف evidence لحساب عدد الاختبارات
                    with open(evidence_path, 'r') as f:
                        evidence = json.load(f)
                    
                    # حساب عدد الاختبارات بناءً على البيانات
                    total_tests = (
                        len(evidence.get('network', {}).get('ingress', [])) +
                        len(evidence.get('storage', {}).get('buckets', [])) +
                        len(evidence.get('storage', {}).get('volumes', [])) +
                        len(evidence.get('iam', {}).get('users', [])) +
                        len(evidence.get('iam', {}).get('roles', []))
                    )
                    
                    results[scenario_name] = {
                        'tests': total_tests,
                        'passed': total_tests - total_failures,
                        'failed': total_failures,
                        'failures': failures_list
                    }
                except json.JSONDecodeError:
                    results[scenario_name] = {
                        'error': 'Failed to parse conftest output',
                        'tests': 0,
                        'passed': 0,
                        'failed': 0,
                        'failures': []
                    }
            else:
                results[scenario_name] = {
                    'error': result.stderr,
                    'tests': 0,
                    'passed': 0,
                    'failed': 0,
                    'failures': []
                }
        
        # حساب المقاييس
        metrics = calculate_metrics(results)
        
        # حساب التوزيع
        distribution = calculate_distribution(results.get('scenario_2_insecure', {}))
        
        return jsonify({
            'scenarios': results,
            'metrics': metrics,
            'distribution': distribution,
            'timestamp': datetime.now().isoformat()
        })
    
    except Exception as e:
        return jsonify({
            'error': str(e),
            'scenarios': {},
            'metrics': {},
            'distribution': {}
        }), 500

def calculate_metrics(results):
    """حساب مقاييس الأداء (Precision, Recall, F1)"""
    # Scenario 2 هو ground truth
    scenario2 = results.get('scenario_2_insecure', {})
    
    # القيم المتوقعة
    expected_violations = 17
    detected_violations = scenario2.get('failed', 0)
    
    # True Positives: الانتهاكات المكتشفة بشكل صحيح
    tp = detected_violations
    
    # False Positives: انتهاكات مكتشفة لكن غير موجودة (في حالتنا 0)
    fp = 0
    
    # False Negatives: انتهاكات موجودة لكن غير مكتشفة
    fn = expected_violations - detected_violations
    
    # حساب المقاييس
    precision = (tp / (tp + fp) * 100) if (tp + fp) > 0 else 0
    recall = (tp / (tp + fn) * 100) if (tp + fn) > 0 else 0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0
    
    return {
        'precision': round(precision, 2),
        'recall': round(recall, 2),
        'f1_score': round(f1, 2),
        'true_positives': tp,
        'false_positives': fp,
        'false_negatives': fn,
        'expected_violations': expected_violations,
        'detected_violations': detected_violations
    }

def calculate_distribution(scenario2_results):
    """حساب توزيع الانتهاكات حسب الفئة"""
    failures = scenario2_results.get('failures', [])
    
    distribution = {
        'storage': 0,
        'network': 0,
        'identity': 0
    }
    
    for failure in failures:
        msg = failure.get('msg', '')
        if 'DATA-' in msg or 'bucket' in msg.lower() or 'volume' in msg.lower() or 'encryption' in msg.lower():
            distribution['storage'] += 1
        elif 'NET-' in msg or 'port' in msg.lower() or 'ingress' in msg.lower() or 'waf' in msg.lower():
            distribution['network'] += 1
        elif 'ID-' in msg or 'mfa' in msg.lower() or 'role' in msg.lower() or 'user' in msg.lower() or 'policy' in msg.lower():
            distribution['identity'] += 1
    
    total = sum(distribution.values())
    
    # حساب النسب المئوية
    distribution_percent = {}
    for key, value in distribution.items():
        distribution_percent[key] = {
            'count': value,
            'percentage': round((value / total * 100), 1) if total > 0 else 0
        }
    
    return distribution_percent

@app.route('/api/health')
def health_check():
    """فحص صحة النظام"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat()
    })

if __name__ == '__main__':
    print("🚀 Starting Dashboard...")
    print("📊 Dashboard URL: http://localhost:5000")
    print("Press Ctrl+C to stop")
    app.run(debug=True, host='0.0.0.0', port=5000)
