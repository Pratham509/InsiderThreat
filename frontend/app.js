// Initialize Lucide icons
lucide.createIcons();

const API_BASE = 'http://127.0.0.1:8000/api';

// DOM Elements
const tbody = document.getElementById('employee-table-body');
const btnRefresh = document.getElementById('btn-refresh');
const totalUsersEl = document.getElementById('total-users');
const criticalThreatsEl = document.getElementById('critical-threats');
const suspiciousThreatsEl = document.getElementById('suspicious-threats');
const safeActivitiesEl = document.getElementById('safe-activities');
const markovStatusEl = document.getElementById('markov-status');

// Modal Elements
const modal = document.getElementById('details-modal');
const btnCloseModal = document.getElementById('btn-close-modal');
const modalEmpId = document.getElementById('modal-emp-id');
const modalMlScore = document.getElementById('modal-ml-score');
const modalSeqScore = document.getElementById('modal-seq-score');
const modalUnifiedScore = document.getElementById('modal-unified-score');
const modalMlBar = document.getElementById('modal-ml-score-bar');
const modalSeqBar = document.getElementById('modal-seq-score-bar');

// Check Backend Health
async function checkHealth() {
    try {
        const response = await fetch(`${API_BASE}/health`);
        const data = await response.json();
        if (data.markov_available) {
            markovStatusEl.textContent = 'Active (MySQL)';
            markovStatusEl.style.color = 'var(--color-success)';
        } else {
            markovStatusEl.textContent = 'Offline (Missing module)';
            markovStatusEl.style.color = 'var(--color-warning)';
        }
    } catch (error) {
        markovStatusEl.textContent = 'API Disconnected';
        markovStatusEl.style.color = 'var(--color-danger)';
        console.error('Health check failed', error);
    }
}

// Fetch and Render Data
async function loadData() {
    btnRefresh.innerHTML = '<i data-lucide="refresh-cw" class="spinning"></i> Refreshing...';
    lucide.createIcons();
    
    try {
        const response = await fetch(`${API_BASE}/employees`);
        if (!response.ok) throw new Error('Failed to fetch data');
        
        const data = await response.json();
        
        // Update KPIs
        totalUsersEl.textContent = data.length;
        criticalThreatsEl.textContent = data.filter(d => d.risk_level === 'CRITICAL').length;
        suspiciousThreatsEl.textContent = data.filter(d => d.risk_level === 'MEDIUM').length;
        safeActivitiesEl.textContent = data.filter(d => d.risk_level === 'LOW').length;
        
        // Render Table
        tbody.innerHTML = '';
        data.forEach(emp => {
            const tr = document.createElement('tr');
            
            // Format ID for display (shorter)
            const shortId = emp.id.substring(0, 8) + '...';
            
            tr.innerHTML = `
                <td>
                    <div style="font-weight: 500; margin-bottom: 4px;">${emp.mysql_id}</div>
                    <div style="font-size: 12px; color: var(--text-secondary);">${shortId}</div>
                </td>
                <td>
                    <div style="display: flex; align-items: center; gap: 8px;">
                        <div style="width: 60px; height: 6px; background: rgba(255,255,255,0.1); border-radius: 3px;">
                            <div style="width: ${emp.ml_score}%; height: 100%; background: var(--accent-blue); border-radius: 3px;"></div>
                        </div>
                        ${emp.ml_score.toFixed(1)}
                    </div>
                </td>
                <td>
                    <div style="display: flex; align-items: center; gap: 8px;">
                        <div style="width: 60px; height: 6px; background: rgba(255,255,255,0.1); border-radius: 3px;">
                            <div style="width: ${emp.seq_score}%; height: 100%; background: #8b5cf6; border-radius: 3px;"></div>
                        </div>
                        ${emp.seq_score.toFixed(1)}
                    </div>
                </td>
                <td style="font-weight: 600; font-size: 16px;">${emp.unified_score.toFixed(1)}</td>
                <td>
                    <span class="risk-badge risk-${emp.risk_level}">${emp.risk_level}</span>
                </td>
                <td>
                    <button class="btn-action" onclick="viewDetails('${emp.id}', '${emp.mysql_id}', ${emp.ml_score}, ${emp.seq_score}, ${emp.unified_score})">
                        Investigate
                    </button>
                </td>
            `;
            tbody.appendChild(tr);
        });
        
    } catch (error) {
        tbody.innerHTML = `<tr><td colspan="6" class="loading-state" style="color: var(--color-danger)">Error loading data. Is the FastAPI backend running?</td></tr>`;
        console.error('Fetch error:', error);
    } finally {
        btnRefresh.innerHTML = '<i data-lucide="refresh-cw"></i> Refresh Data';
        lucide.createIcons();
    }
}

// Global function for modal
window.viewDetails = (id, mysqlId, mlScore, seqScore, unifiedScore) => {
    modalEmpId.textContent = `Investigation: ${mysqlId}`;
    
    // Animate numbers and bars
    modalMlScore.textContent = mlScore.toFixed(1);
    modalSeqScore.textContent = seqScore.toFixed(1);
    modalUnifiedScore.textContent = unifiedScore.toFixed(1);
    
    // Set colors based on score
    if (unifiedScore >= 80) {
        modalUnifiedScore.style.background = 'linear-gradient(to right, #ef4444, #b91c1c)';
    } else if (unifiedScore >= 50) {
        modalUnifiedScore.style.background = 'linear-gradient(to right, #f59e0b, #d97706)';
    } else {
        modalUnifiedScore.style.background = 'linear-gradient(to right, #10b981, #047857)';
    }
    
    modalMlBar.style.width = '0%';
    modalSeqBar.style.width = '0%';
    
    modal.classList.add('active');
    
    // Trigger reflow
    void modalMlBar.offsetWidth;
    
    setTimeout(() => {
        modalMlBar.style.width = `${mlScore}%`;
        modalSeqBar.style.width = `${seqScore}%`;
    }, 100);
};

// Event Listeners
btnRefresh.addEventListener('click', loadData);
btnCloseModal.addEventListener('click', () => modal.classList.remove('active'));
modal.addEventListener('click', (e) => {
    if (e.target === modal) modal.classList.remove('active');
});

// Add spin animation dynamically for refresh button
const style = document.createElement('style');
style.textContent = `
    @keyframes spin { 100% { transform: rotate(360deg); } }
    .spinning { animation: spin 1s linear infinite; }
`;
document.head.appendChild(style);

// Initialize
checkHealth();
loadData();
