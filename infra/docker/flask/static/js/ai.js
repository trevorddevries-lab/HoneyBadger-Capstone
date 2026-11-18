(() => {
    const button = document.getElementById('run-log-analysis');
    const output = document.getElementById('ai-output');
    const status = document.getElementById('ai-status');
    function node(parent, tag, content) {
        const element = document.createElement(tag);
        element.textContent = content;
        parent.appendChild(element);
        return element;
    }
    function render(data) {
        if (typeof data.summary !== 'string') throw new Error('No summary returned.');
        output.replaceChildren();
        const threat = node(output, 'h3', `Threat level / ${data.threat_level || 'Unknown'}`);
        const level = String(data.threat_level || '').toLowerCase();
        if (['low', 'medium', 'high'].includes(level)) threat.classList.add(level);
        node(output, 'p', data.summary);
        for (const [title, values] of [['Patterns', data.patterns], ['Recommendations', data.recommendations]]) {
            if (!Array.isArray(values)) continue;
            node(output, 'h4', title);
            const list = node(output, 'ul', '');
            values.forEach(value => node(list, 'li', String(value)));
        }
    }
    try {
        const saved = JSON.parse(localStorage.getItem('badger_log_assessment'));
        if (saved) { render(saved); status.textContent = 'Saved assessment from this browser.'; }
    } catch { /* Unavailable storage or invalid cache does not block analysis. */ }
    button.addEventListener('click', async () => {
        button.disabled = true;
        status.textContent = 'Assessing captured activity...';
        try {
            const response = await fetch('/api/ai_summary');
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Analysis unavailable.');
            render(data);
            status.textContent = `Assessment completed / ${new Date().toLocaleTimeString()}`;
            try { localStorage.setItem('badger_log_assessment', JSON.stringify(data)); } catch { /* Optional cache. */ }
        } catch (error) { status.textContent = error.message; }
        finally { button.disabled = false; }
    });
})();
