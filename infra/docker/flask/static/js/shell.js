(() => {
    const clock = document.getElementById('local-clock');
    function tick() {
        const now = new Date();
        clock.textContent = now.toLocaleTimeString([], {hour12: false});
        clock.dateTime = now.toISOString();
    }
    tick();
    setInterval(tick, 1000);
    async function update() {
        const status = document.getElementById('connection-status');
        try {
            const response = await fetch('/api/hps');
            if (!response.ok) throw new Error('unavailable');
            const sensors = await response.json();
            const running = sensors.filter(sensor => sensor.status === 'running').length;
            status.textContent = 'API CONNECTED';
            status.classList.add('connected');
            for (const [id, value] of [['sensor-total', sensors.length], ['sensor-running', running]]) {
                const element = document.getElementById(id);
                if (element) element.textContent = String(value).padStart(2, '0');
            }
        } catch {
            status.textContent = 'API UNAVAILABLE';
            status.classList.remove('connected');
        }
    }
    update();
    setInterval(update, 15000);
})();
