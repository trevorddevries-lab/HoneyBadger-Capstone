
// active sessions table 
async function loadSessions(logs){
    const res = await fetch('/api/sessions');
    const sessions = await res.json();

    const body = document.getElementById('sessions-body');
    body.innerHTML = '';

    sessions.forEach(s => {
        const row = document.createElement('tr');

        row.innerHTML = `
        <td>${s.ip}</td>
        <td>${s.starttime}</td>
        <td>${s.endtime || 'Active'}</td>
        <td>${s.sensor}</td>
        `;
        body.appendChild(row);
    });

    console.log("dashboard.js is being loaded!!!")
}
// Top IPS
async function loadTopIPs(){
    const res = await fetch('/api/sessions')
    const sessions = await res.json();

    const counts = {};

    sessions.forEach(s => {
        counts[s.ip] = (counts[s.ip] || 0) + 1;
    });

    const sorted = Object.entries(counts)
        .sort((a, b) => (b[1] - a[1]));

    const body = document.getElementById('ip-body');
    body.innerHTML = '';

    sorted.forEach(([ip, count]) => {
        const row = document.createElement('tr');
        row.innerHTML = `<td>${ip}</td><td>${count}</td>`;
        body.appendChild(row);
    });
}

// attack summary
async function loadSummary(){
    const res = await fetch('/api/summary');
    const data = await res.json();

    const body = document.getElementById('attack-body');
    body.innerHTML = '';

    data.forEach(row => {
        const status = row.success === 1 ? "SUCCESS" : "FAIL";
        const tr = document.createElement('tr');
        tr.innerHTML = `<td>${status}</td><td>${row.count}</td>`;
        body.appendChild(tr);
    });
}

