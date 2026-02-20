#!/usr/bin/env python3
"""
Enhanced Compliance Dashboard Backend
Flask API for ZT Saudi Security Controls Dashboard
"""
from flask import Flask, jsonify, request, render_template, send_file
from flask_cors import CORS
from pathlib import Path
import json
import yaml
import subprocess
from datetime import datetime
from collections import defaultdict

app = Flask(__name__)
CORS(app)

# Paths
BASE_DIR = Path(__file__).parent.parent
CONTROLS_MAP = BASE_DIR / 'mappings' / 'controls_map.yaml'
POLICIES_DIR = BASE_DIR / 'policies' / 'rego'
EVIDENCE_DIR = BASE_DIR / 'evidence'
RESULTS_FILE = BASE_DIR / 'dashboard' / 'data' / 'compliance_results.json'

# Ensure data directory exists
(BASE_DIR / 'dashboard' / 'data').mkdir(parents=True, exist_ok=True)

def load_controls_map():
    """تحميل خريطة الضوابط"""
    with open(CONTROLS_MAP) as f:
        return yaml.safe_load(f)

def load_compliance_results():
    """تحميل نتائج الامتثال المحفوظة"""
    if not RESULTS_FILE.exists():
        return None
    
    with open(RESULTS_FILE) as f:
        return json.load(f)

def save_compliance_results(results):
    """حفظ نتائج الامتثال"""
    with open(RESULTS_FILE, 'w') as f:
        json.dump(results, f, indent=2)

def evaluate_control(control, evidence):
    """تقييم ضابط واحد باستخدام OPA"""
    pillar = control['zero_trust_pillar'].lower().replace(' ', '_').replace('_and_', '_')
    rule_id = control['rule_id']
    
    # تحديد ملف Rego المناسب
    rego_files = {
        'identity': POLICIES_DIR / 'identity' / 'identity_controls.rego',
        'devices': POLICIES_DIR / 'devices' / 'devices_controls.rego',
        'networks': POLICIES_DIR / 'network' / 'networks_controls.rego',
        'applications_workloads': POLICIES_DIR / 'applications' / 'applications_and_workloads_controls.rego',
        'cross-cutting_capabilities': POLICIES_DIR / 'cross_cutting' / 'cross-cutting_capabilities_controls.rego'
    }
    
    rego_file = rego_files.get(pillar)
    if not rego_file or not rego_file.exists():
        return {
            'status': 'unknown',
            'violations': [],
            'error': f'Rego file not found for pillar: {pillar}'
        }
    
    # تشغيل OPA
    try:
        # حفظ evidence مؤقتاً
        temp_evidence = Path('/tmp/evidence.json')
        with open(temp_evidence, 'w') as f:
            json.dump(evidence, f)
        
        # تشغيل OPA
        package_name = f"cloud.{pillar}"
        result = subprocess.run(
            ['opa', 'eval', '--data', str(rego_file), '--input', str(temp_evidence),
             f'data.{package_name}.deny', '--format', 'json'],
            capture_output=True,
            text=True,
            timeout=10
        )
        
        if result.returncode == 0:
            opa_output = json.loads(result.stdout)
            violations = opa_output.get('result', [{}])[0].get('expressions', [{}])[0].get('value', [])
            
            # فلترة الانتهاكات الخاصة بهذا الضابط
            control_violations = [v for v in violations if v.get('rule_id') == rule_id]
            
            return {
                'status': 'fail' if control_violations else 'pass',
                'violations': control_violations
            }
        else:
            return {
                'status': 'error',
                'violations': [],
                'error': result.stderr
            }
    
    except Exception as e:
        return {
            'status': 'error',
            'violations': [],
            'error': str(e)
        }

def evaluate_all_controls(evidence_path):
    """تقييم جميع الضوابط"""
    controls = load_controls_map()
    
    # تحميل الأدلة
    with open(evidence_path) as f:
        evidence = json.load(f)
    
    results = []
    for control in controls:
        evaluation = evaluate_control(control, evidence)
        
        results.append({
            'rule_id': control['rule_id'],
            'control_id': control['control_id'],
            'control_text': control['control_text'],
            'pillar': control['zero_trust_pillar'],
            'severity': control['severity'],
            'status': evaluation['status'],
            'violations': evaluation.get('violations', []),
            'standards': {
                'CCC': control.get('ccc_refs', []),
                'HIPAA': control.get('hipaa_refs', []),
                'SeHE': control.get('seHe_refs', [])
            }
        })
    
    # حساب الإحصائيات
    stats = calculate_statistics(results)
    
    final_results = {
        'evaluated_at': datetime.now().isoformat(),
        'total_controls': len(results),
        'statistics': stats,
        'controls': results
    }
    
    # حفظ النتائج
    save_compliance_results(final_results)
    
    return final_results

def calculate_statistics(results):
    """حساب الإحصائيات"""
    total = len(results)
    passed = sum(1 for r in results if r['status'] == 'pass')
    failed = sum(1 for r in results if r['status'] == 'fail')
    errors = sum(1 for r in results if r['status'] == 'error')
    
    # حسب الشدة
    by_severity = defaultdict(lambda: {'total': 0, 'passed': 0, 'failed': 0})
    for r in results:
        severity = r['severity']
        by_severity[severity]['total'] += 1
        if r['status'] == 'pass':
            by_severity[severity]['passed'] += 1
        elif r['status'] == 'fail':
            by_severity[severity]['failed'] += 1
    
    # حسب الركيزة
    by_pillar = defaultdict(lambda: {'total': 0, 'passed': 0, 'failed': 0})
    for r in results:
        pillar = r['pillar']
        by_pillar[pillar]['total'] += 1
        if r['status'] == 'pass':
            by_pillar[pillar]['passed'] += 1
        elif r['status'] == 'fail':
            by_pillar[pillar]['failed'] += 1
    
    # حساب النسب
    for pillar_data in by_pillar.values():
        if pillar_data['total'] > 0:
            pillar_data['compliance'] = round((pillar_data['passed'] / pillar_data['total']) * 100, 1)
    
    # حسب المعيار
    by_standard = {
        'CCC': {'total': total, 'passed': passed, 'compliance': round((passed / total) * 100, 1) if total > 0 else 0},
        'HIPAA': {'total': total, 'passed': passed, 'compliance': round((passed / total) * 100, 1) if total > 0 else 0},
        'SeHE': {'total': total, 'passed': passed, 'compliance': round((passed / total) * 100, 1) if total > 0 else 0}
    }
    
    return {
        'overall_compliance': round((passed / total) * 100, 1) if total > 0 else 0,
        'total_controls': total,
        'passed': passed,
        'failed': failed,
        'errors': errors,
        'by_severity': dict(by_severity),
        'by_pillar': dict(by_pillar),
        'by_standard': by_standard
    }

# ==================== API Endpoints ====================

@app.route('/')
def index():
    """الصفحة الرئيسية"""
    return render_template('index.html')

@app.route('/api/compliance/overview')
def get_overview():
    """GET /api/compliance/overview - إحصائيات عامة"""
    results = load_compliance_results()
    
    if not results:
        return jsonify({
            'error': 'No compliance results found. Run evaluation first.',
            'message': 'POST to /api/compliance/evaluate to generate results'
        }), 404
    
    return jsonify({
        'evaluated_at': results['evaluated_at'],
        **results['statistics']
    })

@app.route('/api/compliance/controls')
def get_controls():
    """GET /api/compliance/controls - قائمة الضوابط مع فلترة"""
    results = load_compliance_results()
    
    if not results:
        return jsonify({'error': 'No compliance results found'}), 404
    
    controls = results['controls']
    
    # فلترة
    pillar = request.args.get('pillar')
    severity = request.args.get('severity')
    standard = request.args.get('standard')
    status = request.args.get('status')
    
    if pillar:
        controls = [c for c in controls if c['pillar'] == pillar]
    
    if severity:
        controls = [c for c in controls if c['severity'] == severity]
    
    if status:
        controls = [c for c in controls if c['status'] == status]
    
    if standard:
        controls = [c for c in controls if standard in c['standards'] and c['standards'][standard]]
    
    return jsonify({
        'total': len(controls),
        'controls': controls
    })

@app.route('/api/compliance/control/<rule_id>')
def get_control_detail(rule_id):
    """GET /api/compliance/control/:rule_id - تفاصيل ضابط محدد"""
    results = load_compliance_results()
    
    if not results:
        return jsonify({'error': 'No compliance results found'}), 404
    
    control = next((c for c in results['controls'] if c['rule_id'] == rule_id), None)
    
    if not control:
        return jsonify({'error': f'Control {rule_id} not found'}), 404
    
    return jsonify(control)

@app.route('/api/compliance/evaluate', methods=['POST'])
def evaluate():
    """POST /api/compliance/evaluate - تشغيل تقييم جديد"""
    data = request.get_json()
    evidence_path = data.get('evidence_path')
    
    if not evidence_path:
        evidence_path = EVIDENCE_DIR / 'aggregated_evidence.json'
    else:
        evidence_path = Path(evidence_path)
    
    if not evidence_path.exists():
        return jsonify({
            'error': f'Evidence file not found: {evidence_path}'
        }), 400
    
    try:
        results = evaluate_all_controls(evidence_path)
        
        return jsonify({
            'status': 'success',
            'evaluated_at': results['evaluated_at'],
            'total_controls': results['total_controls'],
            'passed': results['statistics']['passed'],
            'failed': results['statistics']['failed']
        })
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'error': str(e)
        }), 500

@app.route('/api/compliance/pillars')
def get_pillars():
    """GET /api/compliance/pillars - قائمة الركائز"""
    controls = load_controls_map()
    pillars = list(set(c['zero_trust_pillar'] for c in controls))
    return jsonify({'pillars': sorted(pillars)})

@app.route('/api/compliance/severities')
def get_severities():
    """GET /api/compliance/severities - قائمة مستويات الشدة"""
    return jsonify({'severities': ['critical', 'high', 'medium', 'low']})

@app.route('/api/compliance/standards')
def get_standards():
    """GET /api/compliance/standards - قائمة المعايير"""
    return jsonify({'standards': ['CCC', 'HIPAA', 'SeHE']})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
