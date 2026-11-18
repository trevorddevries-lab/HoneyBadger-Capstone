function makeCell(row, value) { const cell = document.createElement('td'); cell.textContent = value; row.appendChild(cell); return cell; }
async function loadTable(endpoint, bodyId, fields, onData) {
    const body = document.getElementById(bodyId);
    try {
        const response = await fetch(endpoint); if (!response.ok) throw new Error('Telemetry unavailable.');
        const data = await response.json(); body.replaceChildren();
        data.forEach(item => { const row = document.createElement('tr'); fields.forEach(field => {
            const cell = makeCell(row, item[field] ?? '—');
            if (field === 'status') { const pill = document.createElement('span'); pill.className = 'status-pill' + (item[field] === 'running' ? '' : ' stopped'); pill.textContent = item[field]; cell.replaceChildren(pill); }
        }); body.appendChild(row); });
        if (!data.length) { const row = document.createElement('tr'); row.className = 'empty-row'; makeCell(row, 'No captured activity yet.').colSpan = fields.length; body.appendChild(row); }
        if (onData) onData(data);
    } catch { body.replaceChildren(); const row = document.createElement('tr'); row.className = 'error-row'; makeCell(row, 'Telemetry unavailable. Retrying shortly.').colSpan = fields.length; body.appendChild(row); }
}
function refresh() {
    loadTable('/api/hps','sessions-body',['name','ip','status']);
    loadTable('/api/top_ips','ip-body',['src_ip','count']);
    loadTable('/api/summary','attack-body',['ip','count'], data => {
        document.getElementById('source-total').textContent = String(data.length).padStart(2,'0');
        document.getElementById('command-total').textContent = String(data.reduce((total,row) => total + Number(row.count || 0), 0)).padStart(2,'0');
    });
}
refresh(); setInterval(refresh,15000);
