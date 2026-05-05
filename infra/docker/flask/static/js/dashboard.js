
// active sessions table 
async function active_sessions() 
{
    console.log("Loading the sessions table function");

    const response = await fetch('api/hps');
    const data = await response.json();
    if(!response.ok) {
        console.log("Failed to fetch data");
    }

    const body = document.getElementById("sessions-body");

    body.innerHTML = "";

    data.forEach(row => {
    const tr = document.createElement('tr');

    tr.innerHTML = `
        <td>${row.name}</td>
        <td>${row.ip}</td>
        <td>${row.count}</td>
        <td>${row.time}</td>
    `;

    body.appendChild(tr);
    });
    console.log("Table should be loaded");
}
// Top IPS
async function loadTopIPs()
{
    const res = await fetch('/api/top_ips');
    const data = await res.json();

    console.log(data);

    const body = document.getElementById('ip-body');
    body.innerHTML = '';

    data.forEach(row => {
        const tr = document.createElement('tr');
        tr.innerHTML = `<td>${row.src_ip}</td><td>${row.count}</td>`;
        body.appendChild(tr);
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

active_sessions();
loadTopIPs();
loadSummary();