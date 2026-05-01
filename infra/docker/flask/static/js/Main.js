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
    const response = await fetch('/api/hps'); // need to make an api for this in app.py
    const data = await response.json();

    const body = document.getElementById("active_hps");
    body.innerHTML = "";

    data.foreach(row => {
        const status = row.success === 1;
        if(row.success === 1){
            console.log("Success");
        } else {
            console.log("Error in the honeypot table, loading the table");
        }
        const tr = document.createElement('tr');
        tr.innerHTML = `<td>${status}</td><td>${row.count}</td>`;
        body.appendChild(tr);
        console.log("Should be seeing table right now");
    });
}

loadTable();
