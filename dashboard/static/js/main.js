// Dashboard Main JavaScript
const API_BASE = window.location.origin;

let pillarChart, severityChart;
let currentFilters = { pillar: '', severity: '', status: '' };

// Load data on page load
document.addEventListener('DOMContentLoaded', () => {
    loadOverview();
    loadControls();
    setupEventListeners();
});

function setupEventListeners() {
    document.getElementById('applyFilters').addEventListener('click', applyFilters);
    document.getElementById('refreshData').addEventListener('click', () => {
        loadOverview();
        loadControls();
    });
}

async function loadOverview() {
    try {
        const response = await fetch(`${API_BASE}/api/compliance/overview`);
        
        if (!response.ok) {
            console.error('No compliance data found');
            document.getElementById('overallCompliance').textContent = 'No Data';
            return;
        }
        
        const data = await response.json();
        
        // Overall compliance
        const compliance = data.overall_compliance || 0;
        document.getElementById('overallCompliance').innerHTML = `<span class="score-value">${compliance.toFixed(1)}</span>%`;
        document.getElementById('progressFill').style.width = `${compliance}%`;
        document.getElementById('lastUpdated').textContent = new Date(data.evaluated_at).toLocaleString();
        
        // Severity breakdown
        updateSeverityCards(data.by_severity);
        
        // Pillar breakdown
        updatePillarList(data.by_pillar);
        
        // Standards
        if (data.by_standard) {
            document.getElementById('cccScore').textContent = `${data.by_standard.CCC.compliance}%`;
            document.getElementById('hipaaScore').textContent = `${data.by_standard.HIPAA.compliance}%`;
            document.getElementById('seheScore').textContent = `${data.by_standard.SeHE.compliance}%`;
        }
        
        // Charts
        createPillarChart(data.by_pillar);
        createSeverityChart(data.by_severity);
        
    } catch (error) {
        console.error('Error loading overview:', error);
    }
}

function updateSeverityCards(bySeverity) {
    const severities = ['critical', 'high', 'medium', 'low'];
    
    severities.forEach(severity => {
        const data = bySeverity[severity] || { total: 0, passed: 0, failed: 0 };
        document.getElementById(`${severity}Count`).textContent = data.total;
        document.getElementById(`${severity}Pass`).textContent = data.passed;
        document.getElementById(`${severity}Fail`).textContent = data.failed;
    });
}

function updatePillarList(byPillar) {
    const pillarList = document.getElementById('pillarList');
    pillarList.innerHTML = '';
    
    // Load pillars for filter
    const filterPillar = document.getElementById('filterPillar');
    filterPillar.innerHTML = '<option value="">All Pillars</option>';
    
    Object.entries(byPillar).forEach(([pillar, data]) => {
        // Pillar item
        const item = document.createElement('div');
        item.className = 'pillar-item';
        item.innerHTML = `
            <span class="pillar-name">${pillar}</span>
            <span class="pillar-compliance">${data.compliance}%</span>
        `;
        pillarList.appendChild(item);
        
        // Filter option
        const option = document.createElement('option');
        option.value = pillar;
        option.textContent = pillar;
        filterPillar.appendChild(option);
    });
}

function createPillarChart(byPillar) {
    const ctx = document.getElementById('pillarChart');
    
    if (pillarChart) {
        pillarChart.destroy();
    }
    
    const labels = Object.keys(byPillar);
    const data = Object.values(byPillar).map(p => p.compliance);
    
    pillarChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Compliance %',
                data: data,
                backgroundColor: [
                    'rgba(102, 126, 234, 0.8)',
                    'rgba(118, 75, 162, 0.8)',
                    'rgba(237, 100, 166, 0.8)',
                    'rgba(255, 154, 158, 0.8)',
                    'rgba(250, 208, 196, 0.8)'
                ],
                borderColor: [
                    'rgba(102, 126, 234, 1)',
                    'rgba(118, 75, 162, 1)',
                    'rgba(237, 100, 166, 1)',
                    'rgba(255, 154, 158, 1)',
                    'rgba(250, 208, 196, 1)'
                ],
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            scales: {
                y: {
                    beginAtZero: true,
                    max: 100,
                    ticks: {
                        callback: function(value) {
                            return value + '%';
                        }
                    }
                }
            },
            plugins: {
                legend: {
                    display: false
                }
            }
        }
    });
}

function createSeverityChart(bySeverity) {
    const ctx = document.getElementById('severityChart');
    
    if (severityChart) {
        severityChart.destroy();
    }
    
    const severities = ['critical', 'high', 'medium', 'low'];
    const passed = severities.map(s => bySeverity[s]?.passed || 0);
    const failed = severities.map(s => bySeverity[s]?.failed || 0);
    
    severityChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: severities.map(s => s.charAt(0).toUpperCase() + s.slice(1)),
            datasets: [
                {
                    label: 'Passed',
                    data: passed,
                    backgroundColor: 'rgba(46, 204, 113, 0.8)',
                    borderColor: 'rgba(46, 204, 113, 1)',
                    borderWidth: 2
                },
                {
                    label: 'Failed',
                    data: failed,
                    backgroundColor: 'rgba(231, 76, 60, 0.8)',
                    borderColor: 'rgba(231, 76, 60, 1)',
                    borderWidth: 2
                }
            ]
        },
        options: {
            responsive: true,
            scales: {
                x: {
                    stacked: true
                },
                y: {
                    stacked: true,
                    beginAtZero: true
                }
            }
        }
    });
}

async function loadControls() {
    try {
        const params = new URLSearchParams(currentFilters);
        const response = await fetch(`${API_BASE}/api/compliance/controls?${params}`);
        
        if (!response.ok) {
            console.error('Failed to load controls');
            return;
        }
        
        const data = await response.json();
        updateControlsTable(data.controls);
        
    } catch (error) {
        console.error('Error loading controls:', error);
    }
}

function updateControlsTable(controls) {
    const tbody = document.getElementById('controlsTableBody');
    tbody.innerHTML = '';
    
    controls.forEach(control => {
        const row = document.createElement('tr');
        
        const statusClass = control.status === 'pass' ? 'status-pass' : 
                           control.status === 'fail' ? 'status-fail' : 'status-error';
        const statusText = control.status === 'pass' ? '✅ Pass' : 
                          control.status === 'fail' ? '❌ Fail' : '⚠️ Error';
        
        const violationsCount = control.violations ? control.violations.length : 0;
        
        row.innerHTML = `
            <td><strong>${control.rule_id}</strong></td>
            <td>${control.control_text}</td>
            <td>${control.pillar}</td>
            <td><span class="severity-${control.severity}">${control.severity}</span></td>
            <td><span class="status-badge ${statusClass}">${statusText}</span></td>
            <td>${violationsCount}</td>
        `;
        
        tbody.appendChild(row);
    });
}

function applyFilters() {
    currentFilters.pillar = document.getElementById('filterPillar').value;
    currentFilters.severity = document.getElementById('filterSeverity').value;
    currentFilters.status = document.getElementById('filterStatus').value;
    
    loadControls();
}
