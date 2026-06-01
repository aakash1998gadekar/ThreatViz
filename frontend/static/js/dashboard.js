/**
 * ThreatViz - Dashboard JavaScript
 * Handles API calls, chart rendering, and UI interactions
 */

const API_BASE = '/api';
let threatMap = null;

// ===== INITIALIZATION =====
document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    loadDashboard();
    updateTimestamp();
    // Auto-refresh every 60 seconds
    setInterval(loadDashboard, 60000);
});

// ===== NAVIGATION =====
function initNavigation() {
    document.querySelectorAll('.nav-links li').forEach(item => {
        item.addEventListener('click', () => {
            const tab = item.dataset.tab;
            switchTab(tab);
        });
    });
}

function switchTab(tab) {
    // Update nav
    document.querySelectorAll('.nav-links li').forEach(el => el.classList.remove('active'));
    document.querySelector(`[data-tab="${tab}"]`).classList.add('active');

    // Update content
    document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
    document.getElementById(`tab-${tab}`).classList.add('active');

    // Update title
    const titles = {
        overview: 'Dashboard Overview',
        search: 'IOC Enrichment Search',
        map: 'Geographic Threat Map',
        mitre: 'MITRE ATT&CK Heatmap',
        feeds: 'Threat Intelligence Feeds',
    };
    document.getElementById('pageTitle').textContent = titles[tab] || 'Dashboard';

    // Lazy-load tab content
    if (tab === 'map') initThreatMap();
    if (tab === 'mitre') loadMitreHeatmap();
    if (tab === 'feeds') loadFeeds();
}

// ===== DASHBOARD OVERVIEW =====
async function loadDashboard() {
    try {
        const [stats, timeline, severity] = await Promise.all([
            fetchAPI('/dashboard/stats'),
            fetchAPI('/dashboard/timeline'),
            fetchAPI('/dashboard/severity-distribution'),
        ]);

        updateKPIs(stats);
        renderTimeline(timeline);
        renderSeverityChart(severity);
        renderRecentIOCs(stats.recent_iocs);
    } catch (err) {
        console.error('Failed to load dashboard:', err);
    }
}

function updateKPIs(stats) {
    animateNumber('criticalCount', stats.critical_iocs);
    animateNumber('highCount', stats.high_iocs);
    animateNumber('mediumCount', stats.medium_iocs);
    animateNumber('lowCount', stats.low_iocs);
    animateNumber('totalCount', stats.total_iocs);
}

function animateNumber(elementId, target) {
    const el = document.getElementById(elementId);
    const start = parseInt(el.textContent) || 0;
    const duration = 800;
    const startTime = performance.now();

    function update(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        el.textContent = Math.round(start + (target - start) * eased);
        if (progress < 1) requestAnimationFrame(update);
    }
    requestAnimationFrame(update);
}

function renderTimeline(data) {
    const trace1 = {
        x: data.map(d => d.date),
        y: data.map(d => d.count),
        type: 'scatter',
        mode: 'lines+markers',
        name: 'IOC Count',
        line: { color: '#06b6d4', width: 2 },
        marker: { size: 4 },
        fill: 'tozeroy',
        fillcolor: 'rgba(6, 182, 212, 0.1)',
    };

    const trace2 = {
        x: data.map(d => d.date),
        y: data.map(d => d.avg_severity),
        type: 'scatter',
        mode: 'lines',
        name: 'Avg Severity',
        yaxis: 'y2',
        line: { color: '#f97316', width: 2, dash: 'dot' },
    };

    const layout = {
        paper_bgcolor: 'transparent',
        plot_bgcolor: 'transparent',
        font: { color: '#9ca3af', size: 11 },
        margin: { t: 10, r: 50, b: 40, l: 50 },
        xaxis: { gridcolor: '#1f2937', showgrid: true },
        yaxis: { title: 'IOC Count', gridcolor: '#1f2937', showgrid: true },
        yaxis2: { title: 'Avg Severity', overlaying: 'y', side: 'right', range: [0, 10] },
        legend: { x: 0, y: 1.15, orientation: 'h' },
        height: 280,
    };

    Plotly.newPlot('timelineChart', [trace1, trace2], layout, { responsive: true, displayModeBar: false });
}

function renderSeverityChart(data) {
    const trace = {
        values: data.map(d => d.count),
        labels: data.map(d => d.severity.charAt(0).toUpperCase() + d.severity.slice(1)),
        type: 'pie',
        hole: 0.55,
        marker: {
            colors: data.map(d => d.color || getSeverityColor(d.severity)),
        },
        textinfo: 'label+percent',
        textfont: { size: 11, color: '#e5e7eb' },
    };

    const layout = {
        paper_bgcolor: 'transparent',
        plot_bgcolor: 'transparent',
        font: { color: '#9ca3af' },
        margin: { t: 10, r: 10, b: 10, l: 10 },
        showlegend: false,
        height: 280,
    };

    Plotly.newPlot('severityChart', [trace], layout, { responsive: true, displayModeBar: false });
}

function renderRecentIOCs(iocs) {
    const tbody = document.getElementById('recentIocsTable');
    tbody.innerHTML = iocs.map(ioc => `
        <tr>
            <td><code>${escapeHtml(ioc.value)}</code></td>
            <td><span class="tag">${ioc.type}</span></td>
            <td><span class="severity-badge severity-${getSeverityClass(ioc.severity)}">${ioc.severity.toFixed(1)}</span></td>
            <td>${ioc.country || '--'}</td>
        </tr>
    `).join('');
}

// ===== IOC SEARCH =====
async function enrichIOC() {
    const value = document.getElementById('iocInput').value.trim();
    const iocType = document.getElementById('iocTypeSelect').value || null;

    if (!value) return;

    const resultsDiv = document.getElementById('enrichmentResults');
    resultsDiv.classList.remove('hidden');
    resultsDiv.innerHTML = '<div class="loading"><div class="spinner"></div></div>';

    try {
        const result = await fetchAPI('/ioc/enrich', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ value, ioc_type: iocType }),
        });
        renderEnrichmentResults(result);
    } catch (err) {
        resultsDiv.innerHTML = `<div class="result-header"><h3>Error: ${err.message}</h3></div>`;
    }
}

function renderEnrichmentResults(result) {
    const resultsDiv = document.getElementById('enrichmentResults');
    const severityClass = getSeverityClass(result.severity_score);

    resultsDiv.innerHTML = `
        <div class="result-header">
            <h3><code>${escapeHtml(result.value)}</code> <span class="tag">${result.ioc_type}</span></h3>
            <div class="severity-badge severity-${severityClass}">
                Score: ${result.severity_score.toFixed(1)} / 10
            </div>
        </div>
        <div class="source-cards">
            ${Object.entries(result.sources).map(([source, data]) => `
                <div class="source-card">
                    <h4><i class="fas fa-shield"></i> ${source.toUpperCase()}</h4>
                    <div class="score" style="color: ${getScoreColor(data.score)}">${data.score.toFixed(1)}</div>
                    <div class="details">
                        ${Object.entries(data.details).map(([key, val]) => 
                            `<p><strong>${formatKey(key)}:</strong> ${formatValue(val)}</p>`
                        ).join('')}
                    </div>
                </div>
            `).join('')}
        </div>
        <div class="result-details">
            <div class="detail-section">
                <h4><i class="fas fa-tags"></i> Tags</h4>
                <div class="tag-list">
                    ${result.tags.map(t => `<span class="tag">${escapeHtml(t)}</span>`).join('')}
                </div>
            </div>
            <div class="detail-section">
                <h4><i class="fas fa-sitemap"></i> MITRE ATT&CK Techniques</h4>
                <div class="tag-list">
                    ${result.mitre_techniques.length ? 
                        result.mitre_techniques.map(t => `<span class="tag mitre">${t}</span>`).join('') : 
                        '<span style="color: var(--text-muted)">None identified</span>'}
                </div>
            </div>
        </div>
    `;
    resultsDiv.classList.remove('hidden');
}

// ===== THREAT MAP =====
async function initThreatMap() {
    if (threatMap) return; // Already initialized

    threatMap = L.map('threatMap').setView([20, 0], 2);
    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
        attribution: '&copy; OpenStreetMap &copy; CARTO',
        maxZoom: 18,
    }).addTo(threatMap);

    try {
        const geoData = await fetchAPI('/dashboard/geo');
        geoData.forEach(point => {
            const color = getScoreColor(point.severity);
            const radius = Math.max(5, point.severity * 2);

            L.circleMarker([point.lat, point.lon], {
                radius: radius,
                fillColor: color,
                color: color,
                weight: 1,
                opacity: 0.8,
                fillOpacity: 0.5,
            })
            .bindPopup(`
                <div style="color:#000">
                    <strong>${escapeHtml(point.value)}</strong><br>
                    Country: ${point.country}<br>
                    Severity: <strong>${point.severity.toFixed(1)}</strong>
                </div>
            `)
            .addTo(threatMap);
        });
    } catch (err) {
        console.error('Failed to load geo data:', err);
    }
}

// ===== MITRE ATT&CK HEATMAP =====
async function loadMitreHeatmap() {
    try {
        const data = await fetchAPI('/dashboard/mitre');
        renderMitreHeatmap(data);
    } catch (err) {
        console.error('Failed to load MITRE data:', err);
    }
}

function renderMitreHeatmap(data) {
    const maxCount = Math.max(...data.map(d => d.count));

    const trace = {
        type: 'bar',
        x: data.map(d => d.count),
        y: data.map(d => `${d.technique} - ${d.name}`),
        orientation: 'h',
        marker: {
            color: data.map(d => {
                const intensity = d.count / maxCount;
                return `rgba(233, 69, 96, ${0.3 + intensity * 0.7})`;
            }),
        },
        text: data.map(d => `${d.tactic} | Count: ${d.count}`),
        hoverinfo: 'text',
    };

    const layout = {
        paper_bgcolor: 'transparent',
        plot_bgcolor: 'transparent',
        font: { color: '#9ca3af', size: 11 },
        margin: { t: 10, r: 20, b: 40, l: 280 },
        xaxis: { title: 'Occurrence Count', gridcolor: '#1f2937' },
        yaxis: { autorange: 'reversed' },
        height: Math.max(400, data.length * 30),
    };

    Plotly.newPlot('mitreHeatmap', [trace], layout, { responsive: true, displayModeBar: false });
}

// ===== THREAT FEEDS =====
async function loadFeeds() {
    try {
        const [feeds, recentIOCs] = await Promise.all([
            fetchAPI('/feeds/active'),
            fetchAPI('/feeds/recent?limit=20'),
        ]);

        renderFeeds(feeds);
        renderFeedIOCs(recentIOCs);
    } catch (err) {
        console.error('Failed to load feeds:', err);
    }
}

function renderFeeds(feeds) {
    const container = document.getElementById('feedsList');
    container.innerHTML = feeds.map(feed => `
        <div class="feed-card">
            <h4><span class="feed-status"></span>${escapeHtml(feed.name)}</h4>
            <div class="feed-count">${feed.ioc_count} IOCs</div>
            <div class="feed-meta">Last updated: ${new Date(feed.last_updated).toLocaleString()}</div>
        </div>
    `).join('');
}

function renderFeedIOCs(iocs) {
    const tbody = document.getElementById('feedIocsTable');
    tbody.innerHTML = iocs.map(ioc => `
        <tr>
            <td><code>${escapeHtml(ioc.value)}</code></td>
            <td><span class="tag">${ioc.type}</span></td>
            <td><span class="severity-badge severity-${getSeverityClass(ioc.severity)}">${ioc.severity.toFixed(1)}</span></td>
            <td>${escapeHtml(ioc.source)}</td>
            <td>${ioc.tags.map(t => `<span class="tag">${escapeHtml(t)}</span>`).join(' ')}</td>
            <td>${ioc.timestamp ? new Date(ioc.timestamp).toLocaleTimeString() : '--'}</td>
        </tr>
    `).join('');
}

// ===== EXPORT =====
async function exportData(format) {
    window.open(`${API_BASE}/ioc/export?format=${format}`, '_blank');
}

// ===== UTILITIES =====
async function fetchAPI(endpoint, options = {}) {
    const response = await fetch(`${API_BASE}${endpoint}`, options);
    if (!response.ok) {
        const error = await response.json().catch(() => ({}));
        throw new Error(error.detail || `API error: ${response.status}`);
    }
    return response.json();
}

function getSeverityClass(score) {
    if (score >= 8) return 'critical';
    if (score >= 6) return 'high';
    if (score >= 4) return 'medium';
    return 'low';
}

function getSeverityColor(severity) {
    const colors = { critical: '#dc2626', high: '#f97316', medium: '#eab308', low: '#22c55e' };
    return colors[severity] || '#6b7280';
}

function getScoreColor(score) {
    if (score >= 8) return '#dc2626';
    if (score >= 6) return '#f97316';
    if (score >= 4) return '#eab308';
    return '#22c55e';
}

function formatKey(key) {
    return key.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase());
}

function formatValue(val) {
    if (typeof val === 'boolean') return val ? 'Yes' : 'No';
    if (Array.isArray(val)) return val.join(', ') || 'None';
    return String(val);
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function updateTimestamp() {
    document.getElementById('lastUpdated').textContent = `Last updated: ${new Date().toLocaleTimeString()}`;
}

// Allow Enter key to trigger search
document.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && document.activeElement.id === 'iocInput') {
        enrichIOC();
    }
});
