(() => {
    const body = document.getElementById('artifact-list');
    const status = document.getElementById('artifact-status');
    let pending = false;
    function cell(row, value) {
        const element = document.createElement('td');
        element.textContent = value;
        row.appendChild(element);
        return element;
    }
    async function refresh() {
        if (pending) return;
        try {
            const response = await fetch('/api/binaries');
            if (!response.ok) throw new Error('Unable to load captured hashes.');
            const artifacts = await response.json();
            body.replaceChildren();
            for (const artifact of artifacts) {
                const row = document.createElement('tr');
                const code = document.createElement('code');
                code.textContent = artifact.sha256;
                cell(row, '').appendChild(code);
                cell(row, `${(artifact.size / 1024).toFixed(1)} KiB`);
                const state = cell(row, artifact.status.replaceAll('_', ' '));
                if (artifact.error) {
                    const note = document.createElement('p');
                    note.className = 'hint'; note.textContent = artifact.error;
                    state.appendChild(note);
                }
                const actions = cell(row, '');
                actions.className = 'artifact-actions';
                if (artifact.has_report) {
                    const link = document.createElement('a');
                    link.className = 'button secondary';
                    link.href = `/binary-analysis?sha256=${artifact.sha256}`;
                    link.textContent = 'Open report / AI';
                    actions.appendChild(link);
                } else {
                    const button = document.createElement('button');
                    button.dataset.sha256 = artifact.sha256;
                    button.disabled = ['queued', 'running'].includes(artifact.status);
                    button.textContent = button.disabled ? artifact.status :
                        artifact.status === 'failed' ? 'Retry Ghidra' : 'Run Ghidra';
                    actions.appendChild(button);
                }
                body.appendChild(row);
            }
            if (!artifacts.length) {
                const row = document.createElement('tr'); row.className = 'empty-row';
                cell(row, 'No captured files yet. New hashes will appear here without starting analysis.').colSpan = 4;
                body.appendChild(row);
            }
        } catch (error) { status.textContent = error.message; }
    }
    body.addEventListener('click', async event => {
        const button = event.target.closest('button[data-sha256]');
        if (!button) return;
        pending = true; button.disabled = true;
        try {
            const response = await fetch(`/api/binary/${button.dataset.sha256}/analyze`, {method: 'POST'});
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Unable to queue Ghidra.');
            status.textContent = `Local analysis requested for ${button.dataset.sha256}. No OpenAI request was made.`;
        } catch (error) { status.textContent = error.message; }
        finally { pending = false; await refresh(); }
    });
    refresh();
    setInterval(refresh, 3000);
})();
