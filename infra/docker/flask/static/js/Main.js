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

function toggle_popup()
{
    const overlay = document.getElementById('popup');
    overlay.classList.toggle('active') 
}

// Add cowrie button
document.getElemenetById("add-cowrie").addEventListener("click", async () => {
    try {
        const response = await fetch('/api/cowrie', {
            method: 'POST'
        });

        const data = await response.json();

        if(!response.ok){
            console.error("Failed to create Cowrie:", data);
            return;
        }
        console.log("Created Cowrie:", data.name);

        //reloads the table
        honeypot_table();
    } catch(error){
        console.error("Error creating Cowrie:", error);
    }
});


honeypot_table();
