const fleet = document.getElementById('active-hps');
const fleetError = document.getElementById('fleet-error');
function cell(row, value) { const td = document.createElement('td'); td.textContent = value; row.appendChild(td); return td; }
async function honeypot_table() {
    try {
        const response = await fetch('/api/hps');
        if (!response.ok) throw new Error('Unable to load sensor fleet.');
        const data = await response.json();
        fleet.replaceChildren();
        data.forEach(sensor => {
            const row = document.createElement('tr');
            row.className = 'sensor-row'; row.tabIndex = 0; row.dataset.sensor = sensor.name; row.title = 'Browse files';
            cell(row, sensor.name); cell(row, sensor.ip || 'Not assigned');
            const state = document.createElement('span');
            state.className = 'status-pill' + (sensor.status === 'running' ? '' : ' stopped');
            state.textContent = sensor.status; cell(row, '').appendChild(state);
            const control = cell(row, '');
            if (/^cowrie_\d+$/.test(sensor.name)) {
                const button = document.createElement('button'); button.className = 'disable-button';
                button.dataset.name = sensor.name; button.textContent = 'Remove'; control.appendChild(button);
            } else { control.textContent = 'Protected'; control.classList.add('muted'); }
            fleet.appendChild(row);
        });
        if (!data.length) { const row = document.createElement('tr'); row.className = 'empty-row'; const td = cell(row, 'No sensors deployed. Deploy one to begin.'); td.colSpan = 4; fleet.appendChild(row); }
        fleetError.textContent = '';
    } catch(error) { fleetError.textContent = error.message; }
}
let modalOpener = null;
function openModal(id) { modalOpener = document.activeElement; const overlay = document.getElementById(id); overlay.classList.add('active'); overlay.querySelector('button').focus(); }
function closeModal(id) { document.getElementById(id).classList.remove('active'); if (modalOpener) modalOpener.focus(); }
function toggle_popup() { if (document.getElementById('popup').classList.contains('active')) closeModal('popup'); else openModal('popup'); }
function close_disabled_popup() { closeModal('disabled-popup'); }
document.addEventListener('keydown', event => {
    const modal = document.querySelector('.popup-overlay.active');
    if (!modal) return;
    if (event.key === 'Escape') { closeModal(modal.id); return; }
    if (event.key === 'Tab') {
        const controls = [...modal.querySelectorAll('button:not(:disabled)')];
        const first = controls[0], last = controls[controls.length - 1];
        if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    }
});
fleet.addEventListener('click', async event => {
    const button = event.target.closest('.disable-button'); if (!button) return;
    button.disabled = true;
    try {
        const response = await fetch(`/api/cowrie/${encodeURIComponent(button.dataset.name)}`, {method:'DELETE'});
        const data = await response.json(); if (!response.ok) throw new Error(data.error || 'Unable to remove sensor.');
        document.getElementById('disabled-popup-text').textContent = `${button.dataset.name} has been removed. Captured data is preserved.`;
        openModal('disabled-popup'); await honeypot_table();
    } catch(error) { fleetError.textContent = error.message; button.disabled = false; }
});
document.getElementById('add-cowrie').addEventListener('click', async event => {
    const button = event.currentTarget; button.disabled = true; button.textContent = 'Deploying...';
    document.getElementById('deploy-error').textContent = '';
    try {
        const response = await fetch('/api/cowrie', {method:'POST'});
        const data = await response.json(); if (!response.ok) throw new Error(data.error || 'Unable to deploy sensor.');
        closeModal('popup'); await honeypot_table();
    } catch(error) { document.getElementById('deploy-error').textContent = error.message; }
    finally { button.disabled = false; button.textContent = 'Deploy sensor →'; }
});
async function loadJobs() {
    try { const response = await fetch('/api/analysis_jobs'); if (!response.ok) throw new Error(); const jobs = await response.json();
        document.getElementById('binary-total').textContent = String(jobs.filter(job => job.status === 'complete').length).padStart(2,'0');
        document.getElementById('binary-pending').textContent = String(jobs.filter(job => job.status === 'running').length).padStart(2,'0');
    } catch { document.getElementById('binary-total').textContent = 'N/A'; document.getElementById('binary-pending').textContent = 'N/A'; }
}
honeypot_table(); loadJobs(); setInterval(() => { honeypot_table(); loadJobs(); }, 15000);
