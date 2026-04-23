async function loadDashboard(){
    try{
        const response = await fetch('api/logs');
        const logs = await response.json();

        const tableBody = document.getElementById('logs-body');
        tableBody.innerHTML = ''; // clears the old data

        logs.forEach(log => {
            const row = document.createElement('tr');

            const timeCell = document.createElement('td');
            timeCell.textContent = log.timestamp;

            const ipCell = document.createElement('td');
            ipCell.textContent = log.src_ip;

            const inputCell = document.createElement('td');
            inputCell.textContent = log.input;

            row.appendChild(timeCell);
            row.appendChild(ipCell);
            row.appendChild(inputCell);

            tableBody.appendChild(row);
        });
    } catch(error){
        console.log("Error fetching logs");
    }
}

window.onload = loadDashboard;

setInterval(loadDashboard, 5000); // refresh logs every 5 seconds