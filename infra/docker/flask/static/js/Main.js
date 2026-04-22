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

loadTable();
