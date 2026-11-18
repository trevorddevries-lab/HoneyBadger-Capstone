(() => {
    const section = document.getElementById('binary-ai');
    if (!section) return;
    const digest = section.dataset.sha256;
    const endpoint = `/api/binary/${encodeURIComponent(digest)}/ai-report`;
    const button = document.getElementById('generate-binary-ai');
    const status = document.getElementById('binary-ai-status');
    const output = document.getElementById('binary-ai-output');

    // Binary strings and model output are untrusted: render everything as text.
    function text(parent, tag, content) {
        const element = document.createElement(tag);
        element.textContent = content;
        parent.appendChild(element);
        return element;
    }

    function render(report) {
        output.replaceChildren();
        const assessment = report.assessment;
        text(output, 'p', `Threat level: ${assessment.threat_level} · Confidence: ${assessment.confidence}`);
        text(output, 'h3', 'Summary');
        text(output, 'p', assessment.summary);
        text(output, 'h3', 'Likely purpose');
        text(output, 'p', assessment.likely_purpose);
        text(output, 'h3', 'Findings and evidence');
        if (!assessment.findings.length) text(output, 'p', 'No specific findings supported by the supplied evidence.');
        for (const finding of assessment.findings) {
            text(output, 'h4', finding.observation);
            text(output, 'p', finding.interpretation);
            const list = document.createElement('ul');
            for (const id of finding.evidence_ids) {
                const value = report.evidence[id];
                text(list, 'li', `${id}: ${typeof value === 'string' ? value : JSON.stringify(value)}`);
            }
            output.appendChild(list);
        }
        for (const [heading, items] of [['Recommendations', assessment.recommendations], ['Limitations', assessment.limitations]]) {
            text(output, 'h3', heading);
            const list = document.createElement('ul');
            for (const item of items) text(list, 'li', item);
            output.appendChild(list);
        }
        text(output, 'p', `Generated ${new Date(report.generated_at).toLocaleString()} · Model: ${report.model}`);
        const link = text(output, 'a', 'Open saved report as JSON');
        link.href = endpoint;
        status.textContent = 'Saved report for this executable.';
        button.textContent = 'Report Saved';
        button.disabled = true;
    }

    async function load(method) {
        button.disabled = true;
        status.textContent = method === 'POST' ? 'Generating binary report...' : 'Loading saved report...';
        try {
            const response = await fetch(endpoint, {method});
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Unable to load binary report.');
            if (data.report) {
                render(data.report);
            } else {
                status.textContent = 'No AI report generated for this executable yet.';
                button.disabled = false;
            }
        } catch (error) {
            status.textContent = error.message;
            button.disabled = false;
        }
    }

    button.addEventListener('click', () => load('POST'));
    load('GET');
})();
