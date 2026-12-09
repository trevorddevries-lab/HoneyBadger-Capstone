(() => {
    const button = document.getElementById('run-log-analysis');
    const output = document.getElementById('ai-output');
    const status = document.getElementById('ai-status');
    const actions = document.getElementById('report-actions');
    let activeReport = null;
    function node(parent, tag, content, className) {
        const element = document.createElement(tag);
        if (content !== undefined) element.textContent = String(content);
        if (className) element.className = className;
        parent.appendChild(element);
        return element;
    }
    function heading(title) { return node(output, 'h3', title); }
    function list(parent, items) { const ul = node(parent, 'ul'); for (const item of items) node(ul, 'li', item); }
    function citations(parent, ids) {
        const links = node(parent, 'p', 'Evidence: ', 'hint');
        if (!ids.length) { node(links, 'span', 'No distinguishing evidence supplied.'); return; }
        for (const id of ids) {
            const link = node(links, 'a', `[${id}] `); link.href = `#evidence-${id}`;
            link.addEventListener('click', () => { document.getElementById('report-evidence').open = true; });
        }
    }
    function table(parent, headers) {
        const scroll = node(parent, 'div', undefined, 'table-scroll');
        const element = node(scroll, 'table'); const tr = node(node(element, 'thead'), 'tr');
        headers.forEach(header => node(tr, 'th', header));
        return node(element, 'tbody');
    }
    function evidenceText(event) {
        return event.command || event.outcome || [event.url, event.sha256].filter(Boolean).join(' / ');
    }
    function render(report) {
        output.replaceChildren(); activeReport = report; actions.hidden = false;
        const assessment = report.assessment, scope = report.scope;
        const metadata = node(output, 'div', undefined, 'report-metadata');
        node(metadata, 'p', `REPORT ${report.report_id} / ${new Date(report.generated_at).toLocaleString()} / ${report.model}`, 'hint');
        node(metadata, 'p', `Evidence window: ${scope.first_event} → ${scope.last_event}. ${scope.timestamp_basis}.`, 'hint');
        node(metadata, 'p', `${scope.records_submitted} submitted records · ${scope.sessions} sessions · ${scope.sources.length} source addresses. Snapshot, not a live verdict.`, 'hint');
        const metrics = node(output, 'div', undefined, 'metrics report-metrics');
        for (const [label, value] of [['COMMANDS', scope.counts.command || 0], ['AUTH EVENTS', scope.counts.authentication || 0], ['DOWNLOADS', scope.counts.download || 0], ['THREAT LEVEL', assessment.threat_level]]) {
            const metric = node(metrics, 'div', undefined, 'metric'); node(metric, 'span', label, 'metric-label');
            node(metric, 'span', value, 'metric-value');
        }
        heading('01 / Executive assessment');
        node(output, 'p', assessment.summary);
        node(output, 'h4', 'Likely objective (inference)'); node(output, 'p', assessment.likely_objective);
        heading('02 / Tools observed in the attack');
        node(output, 'p', 'Tools referenced in captured commands. Invocation is not proof that execution succeeded, and attacker-side tools may be invisible.', 'hint');
        if (report.observed_tools.length) {
            const body = table(output, ['Tool', 'Observed role', 'Evidence']);
            for (const tool of report.observed_tools) {
                const row = node(body, 'tr'); node(row, 'td', tool.name); node(row, 'td', tool.role);
                citations(node(row, 'td'), tool.evidence_ids);
            }
        } else node(output, 'p', 'No recognized tool invocations were found in the supplied command evidence.');
        heading('03 / Attack stages and supporting evidence');
        if (!assessment.findings.length) node(output, 'p', 'No specific attack-stage findings supported by this window.');
        for (const finding of assessment.findings) {
            const section = node(output, 'section', undefined, 'report-finding');
            node(section, 'h4', `${finding.stage} / ${finding.severity}`);
            node(section, 'p', `Observed: ${finding.observation}`);
            node(section, 'p', `Interpretation: ${finding.interpretation}`);
            citations(section, finding.evidence_ids);
        }
        heading('04 / Is there evidence of AI assistance?');
        const ai = assessment.ai_assistance;
        node(output, 'p', ai.assessment, 'assessment-label'); node(output, 'p', ai.rationale); citations(output, ai.evidence_ids);
        node(output, 'h4', 'Alternative explanations'); list(output, ai.alternative_explanations);
        node(output, 'h4', 'Additional telemetry needed'); list(output, ai.additional_telemetry_needed);
        node(output, 'p', 'An AI service or model name in a command is an unverified reference, not proof that an AI service was reached or used to author the attack.', 'notice');
        node(output, 'h4', `Separate automation assessment / ${assessment.automation.assessment}`);
        node(output, 'p', assessment.automation.rationale); citations(output, assessment.automation.evidence_ids);
        heading('05 / Recommended mitigation tools');
        node(output, 'p', 'Apply controls to real production services after validation. Do not automatically block or alter the research honeypot.', 'hint');
        for (const plan of assessment.mitigation_plans) {
            const tool = report.mitigation_catalog[plan.tool_id];
            const section = node(output, 'section', undefined, 'report-finding');
            node(section, 'h4', `${plan.priority} / ${tool.name}`);
            node(section, 'p', tool.purpose); node(section, 'p', `Why: ${plan.reason}`);
            node(section, 'p', `Action: ${plan.recommended_action}`); node(section, 'p', `Limitations: ${plan.limitations}`);
            citations(section, plan.evidence_ids);
            const link = node(section, 'a', 'Official tool documentation ↗'); link.href = tool.url; link.rel = 'noopener noreferrer';
        }
        if (!assessment.mitigation_plans.length) node(output, 'p', 'Insufficient evidence for a specific mitigation-tool recommendation.');
        heading('06 / Investigation next steps'); list(output, assessment.next_steps);
        heading('07 / Limitations'); list(output, assessment.limitations);
        node(output, 'p', 'Tool identification uses a conservative supported-command catalogue. Aliases, obfuscated commands, and tools running solely on the attacker machine may not be identified.', 'hint');
        const details = node(output, 'details', undefined, 'panel report-evidence'); details.id = 'report-evidence';
        node(details, 'summary', `08 / Evidence timeline · ${scope.records_submitted} records`);
        const body = table(details, ['ID / Time', 'Session / Source', 'Type / Evidence']);
        for (const [id, event] of Object.entries(report.evidence)) {
            const row = node(body, 'tr'); row.id = `evidence-${id}`;
            const when = node(row, 'td'); node(when, 'strong', id); node(when, 'p', event.timestamp);
            const source = node(row, 'td'); node(source, 'code', event.session); node(source, 'p', event.src_ip);
            const content = node(row, 'td'); node(content, 'span', event.kind, 'muted'); node(content, 'p', evidenceText(event));
        }
    }
    async function load(method) {
        button.disabled = true;
        status.textContent = method === 'POST' ? 'Assessing commands, authentication, and downloads. This may take up to 90 seconds...' : 'Loading saved report. No tokens used.';
        try {
            const response = await fetch('/api/ai_summary', {method});
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Report unavailable.');
            if (data.report) {
                render(data.report);
                status.textContent = data.cached ? 'Evidence is unchanged; saved report reused. No new model request.' : method === 'GET' ? 'Saved report loaded. No tokens used. Generate to assess the current data window.' : 'New report generated and saved.';
            } else status.textContent = 'No saved investigation report yet. Generation runs only when you request it.';
        } catch (error) { status.textContent = error.message; }
        finally { button.disabled = false; }
    }
    button.addEventListener('click', () => load('POST'));
    document.getElementById('print-log-report').addEventListener('click', () => { if (activeReport) window.print(); });
    let wasOpen = false;
    window.addEventListener('beforeprint', () => { const details = document.getElementById('report-evidence'); if (details) { wasOpen = details.open; details.open = true; } });
    window.addEventListener('afterprint', () => { const details = document.getElementById('report-evidence'); if (details) details.open = wasOpen; });
    load('GET');
})();
