let logs = [];
const body = document.getElementById('logs-body');
const filter = document.getElementById('log-filter');
function render() {
    const query = filter.value.toLowerCase();
    const visible = logs.filter(log => [log.src_ip,log.input,log.timestamp].some(value => String(value || '').toLowerCase().includes(query)));
    body.replaceChildren();
    visible.forEach(log => { const row = document.createElement('tr'); [log.timestamp, log.src_ip, log.input ?? 'No command captured'].forEach(value => { const cell = document.createElement('td'); cell.textContent = value; row.appendChild(cell); }); body.appendChild(row); });
    if (!visible.length) { const row = document.createElement('tr'); row.className = 'empty-row'; const cell = document.createElement('td'); cell.colSpan = 3; cell.textContent = query ? 'No records match your filter.' : 'No captured sessions yet. The stream will update automatically.'; row.appendChild(cell); body.appendChild(row); }
    document.getElementById('log-count').textContent = `${visible.length} / ${logs.length} RECORDS`;
}
async function refresh() {
    try { const response = await fetch('/api/logs'); if (!response.ok) throw new Error(); logs = await response.json(); render(); document.getElementById('log-updated').textContent = `UPDATED / ${new Date().toLocaleTimeString([], {hour12:false})}`; }
    catch { document.getElementById('log-updated').textContent = 'CONNECTION LOST / RETRYING'; if (!logs.length) { body.replaceChildren(); const row = document.createElement('tr'); row.className = 'error-row'; const cell = document.createElement('td'); cell.colSpan = 3; cell.textContent = 'Unable to load events. Retrying shortly.'; row.appendChild(cell); body.appendChild(row); } }
}
filter.addEventListener('input',render); refresh(); setInterval(refresh,5000);
