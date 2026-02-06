// تحميل البيانات عند فتح الصفحة
document.addEventListener('DOMContentLoaded', function() {
    loadData();
});

// دالة تحميل البيانات من API
async function loadData() {
    const loading = document.getElementById('loading');
    const error = document.getElementById('error');
    const content = document.getElementById('content');
    
    // إظهار شاشة التحميل
    loading.style.display = 'block';
    error.style.display = 'none';
    content.style.display = 'none';
    
    try {
        const response = await fetch('/api/evaluation');
        
        if (!response.ok) {
            throw new Error('Failed to fetch data');
        }
        
        const data = await response.json();
        
        // إخفاء شاشة التحميل وإظهار المحتوى
        loading.style.display = 'none';
        content.style.display = 'block';
        
        // تحديث البيانات
        updateMetrics(data.metrics);
        updateScenarios(data.scenarios);
        updateDistributionChart(data.distribution);
        updateSummaryTable(data.scenarios);
        updateTimestamp(data.timestamp);
        
    } catch (err) {
        console.error('Error loading data:', err);
        loading.style.display = 'none';
        error.style.display = 'block';
    }
}

// تحديث المقاييس
function updateMetrics(metrics) {
    document.getElementById('precision').textContent = metrics.precision + '%';
    document.getElementById('recall').textContent = metrics.recall + '%';
    document.getElementById('f1').textContent = metrics.f1_score + '%';
    document.getElementById('fp').textContent = metrics.false_positives;
    
    // تحديث الحالة
    const target = 95;
    document.getElementById('precision-status').textContent = 
        metrics.precision >= target ? '✅ Target: ≥95%' : '❌ Target: ≥95%';
    document.getElementById('recall-status').textContent = 
        metrics.recall >= target ? '✅ Target: ≥95%' : '❌ Target: ≥95%';
    document.getElementById('f1-status').textContent = 
        metrics.f1_score >= target ? '✅ Target: ≥95%' : '❌ Target: ≥95%';
    document.getElementById('fp-status').textContent = 
        metrics.false_positives <= 5 ? '✅ Target: ≤5' : '❌ Target: ≤5';
}

// تحديث السيناريوهات
function updateScenarios(scenarios) {
    // Scenario 1
    updateScenario('s1', scenarios.scenario_1_secure);
    
    // Scenario 2
    updateScenario('s2', scenarios.scenario_2_insecure);
    updateViolations('s2', scenarios.scenario_2_insecure);
    
    // Scenario 3
    updateScenario('s3', scenarios.scenario_3_mixed);
}

// تحديث سيناريو واحد
function updateScenario(prefix, data) {
    if (data.error) {
        document.getElementById(prefix + '-tests').textContent = 'Error';
        document.getElementById(prefix + '-passed').textContent = '-';
        document.getElementById(prefix + '-failed').textContent = '-';
        document.getElementById(prefix + '-score').textContent = '-';
        document.getElementById(prefix + '-progress').style.width = '0%';
        return;
    }
    
    const tests = data.tests || 0;
    const passed = data.passed || 0;
    const failed = data.failed || 0;
    const score = tests > 0 ? Math.round((passed / tests) * 100) : 0;
    
    document.getElementById(prefix + '-tests').textContent = tests;
    document.getElementById(prefix + '-passed').textContent = passed;
    document.getElementById(prefix + '-failed').textContent = failed;
    document.getElementById(prefix + '-score').textContent = score + '%';
    document.getElementById(prefix + '-progress').style.width = score + '%';
}

// تحديث تفاصيل الانتهاكات
function updateViolations(prefix, data) {
    const container = document.getElementById(prefix + '-violations');
    
    if (!data.failures || data.failures.length === 0) {
        container.innerHTML = '<p>لا توجد انتهاكات</p>';
        return;
    }
    
    // تصنيف الانتهاكات
    const categories = {
        storage: [],
        network: [],
        identity: []
    };
    
    data.failures.forEach(failure => {
        const msg = failure.msg || '';
        if (msg.includes('DATA-') || msg.toLowerCase().includes('bucket') || 
            msg.toLowerCase().includes('volume') || msg.toLowerCase().includes('encryption')) {
            categories.storage.push(msg);
        } else if (msg.includes('NET-') || msg.toLowerCase().includes('port') || 
                   msg.toLowerCase().includes('ingress') || msg.toLowerCase().includes('waf')) {
            categories.network.push(msg);
        } else if (msg.includes('ID-') || msg.toLowerCase().includes('mfa') || 
                   msg.toLowerCase().includes('role') || msg.toLowerCase().includes('policy')) {
            categories.identity.push(msg);
        }
    });
    
    let html = '<h4>تفاصيل الانتهاكات:</h4>';
    
    if (categories.storage.length > 0) {
        html += '<p><strong>🗄️ Storage (' + categories.storage.length + '):</strong></p>';
        html += '<ul>';
        categories.storage.slice(0, 3).forEach(msg => {
            html += '<li>' + msg + '</li>';
        });
        html += '</ul>';
    }
    
    if (categories.network.length > 0) {
        html += '<p><strong>🌐 Network (' + categories.network.length + '):</strong></p>';
        html += '<ul>';
        categories.network.slice(0, 3).forEach(msg => {
            html += '<li>' + msg + '</li>';
        });
        html += '</ul>';
    }
    
    if (categories.identity.length > 0) {
        html += '<p><strong>👤 Identity (' + categories.identity.length + '):</strong></p>';
        html += '<ul>';
        categories.identity.slice(0, 3).forEach(msg => {
            html += '<li>' + msg + '</li>';
        });
        html += '</ul>';
    }
    
    container.innerHTML = html;
}

// تحديث رسم التوزيع
function updateDistributionChart(distribution) {
    const data = [{
        values: [
            distribution.storage?.count || 0,
            distribution.network?.count || 0,
            distribution.identity?.count || 0
        ],
        labels: ['Storage', 'Network', 'Identity'],
        type: 'pie',
        marker: {
            colors: ['#FF6384', '#36A2EB', '#FFCE56']
        },
        textinfo: 'label+percent',
        textposition: 'inside',
        hoverinfo: 'label+value+percent'
    }];
    
    const layout = {
        title: {
            text: 'Violation Distribution - Scenario 2',
            font: { size: 18 }
        },
        height: 400,
        showlegend: true,
        legend: {
            orientation: 'h',
            y: -0.1
        }
    };
    
    Plotly.newPlot('distribution-chart', data, layout, {responsive: true});
}

// تحديث جدول الملخص
function updateSummaryTable(scenarios) {
    const tbody = document.getElementById('summary-tbody');
    
    const scenarioData = [
        { name: 'Scenario 1: Secure', data: scenarios.scenario_1_secure, badge: '✅' },
        { name: 'Scenario 2: Insecure', data: scenarios.scenario_2_insecure, badge: '❌' },
        { name: 'Scenario 3: Mixed', data: scenarios.scenario_3_mixed, badge: '⚠️' }
    ];
    
    let html = '';
    
    scenarioData.forEach(scenario => {
        const tests = scenario.data.tests || 0;
        const passed = scenario.data.passed || 0;
        const failed = scenario.data.failed || 0;
        const score = tests > 0 ? Math.round((passed / tests) * 100) : 0;
        
        html += '<tr>';
        html += '<td>' + scenario.badge + ' ' + scenario.name + '</td>';
        html += '<td>' + tests + '</td>';
        html += '<td style="color: var(--success);">' + passed + '</td>';
        html += '<td style="color: var(--danger);">' + failed + '</td>';
        html += '<td><strong>' + score + '%</strong></td>';
        html += '</tr>';
    });
    
    tbody.innerHTML = html;
}

// تحديث الوقت
function updateTimestamp(timestamp) {
    if (timestamp) {
        const date = new Date(timestamp);
        document.getElementById('timestamp').textContent = date.toLocaleString('ar-SA');
    }
}
