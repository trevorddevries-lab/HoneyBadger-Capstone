// for the logs.html
async function loadTable() {
    const response = await fetch('/api/logs');
    const data = await response.json();

    const labels = data.map(d => d.src_ip);
    const counts = data.map(d => d.count);

    new Chart(document.getElementById("logTable")), {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Attack Count',
                data: counts
            }]
        }
    };
}

async function honeypot_table() 
{
    console.log("Loading the honeypot table function");

    const response = await fetch('/api/hps');
    const data = await response.json();
    if(!response.ok) {
        console.log("Failed to fetch data");
    }

    const body = document.getElementById("active-hps");

    body.innerHTML = "";

    const MANAGED = /^cowrie_\d+$/;

    data.forEach(row => {
        const tr = document.createElement('tr');
        const action = MANAGED.test(row.name)
        ? `<button class="disable-button" data-name="${row.name}">Disable</button>`
        : '';

    tr.innerHTML = `
        <td>${row.name}</td>
        <td>${row.ip}</td>
        <td>${row.status}</td>
        <td>${action}</td>
    `;
    body.appendChild(tr);
    });
    console.log("Table should be loaded");
}

function close_disabled_popup(){
    document.getElementById('disabled-popup').classList.remove('active');
}

document.getElementById("active-hps").addEventListener("click", async (e) => {
    const btn = e.target.closest(".disable-button");
    if (!btn) return;

    const name = btn.dataset.name;
    try {
        const response = await fetch(`/api/cowrie/${encodeURIComponent(name)}`, { method: 'DELETE' });
        const data = await response.json();

        if (!response.ok) {
            console.error("Failed to disable:", data.error);
            return;
        }

        document.getElementById("disabled-popup-text").textContent = `${name} has been disabled and removed.`;
        document.getElementById("disabled-popup").classList.add("active");
        honeypot_table();
    } catch (error) {
        console.error("Error disabling honeypot:", error);
    }
});

function toggle_popup()
{
    const overlay = document.getElementById('popup');
    overlay.classList.toggle('active') 
}

// Add cowrie button
document.getElementById("add-cowrie").addEventListener("click", async () => {
    try {
        const response = await fetch('/api/cowrie', { method: 'POST' });
        const data = await response.json();

        if (!response.ok) {
            console.error("Failed to create Cowrie:", data);
            return;
        }
        console.log("Created Cowrie:", data.name, data.ip);
        toggle_popup();
        honeypot_table();
    } catch (error) {
        console.error("Error creating Cowrie:", error);
    }
});


honeypot_table();
