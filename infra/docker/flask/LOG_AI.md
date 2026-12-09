# Cowrie attack investigation reports

Updated 2026-12-08 for the final meeting on 2026-12-09. This feature belongs
to **Threat intelligence / AI analysis** (`/ai`), not the Binary Lab.

## Requirements addressed

| Meeting request | Implementation |
| --- | --- |
| Can it detect AI use in an attack? | A cautious AI-related indicator assessment, separate from automation. Explicit client/API/SDK references can support a possible indicator; they do not prove an AI authored or performed an attack. |
| More detailed reports | Executive assessment, objective, stages, evidence, sources/sessions/window, next steps, limitations, and a chronological evidence appendix. |
| Identify attack tools | Conservative command-position parsing identifies supported tools actually referenced in captured commands, with evidence links. No scanner or framework is inferred solely from behavior. |
| Recommend mitigation tools | Evidence-linked plans drawn from an allowlisted catalogue: OpenSSH hardening, Fail2ban, Wazuh, and Suricata. Each includes priority, rationale, action, limitations, and official documentation. |

## Demonstration flow

1. Start the normal project from `infra/docker` with `docker compose up -d`.
   Flask source is bind-mounted; an image rebuild is not required for these
   code changes because Pydantic and the OpenAI SDK are already dependencies.
2. Open `/ai`. The latest saved report loads without generating anything.
3. Show the evidence window and counts. Existing captures include historical
   lab tests; do not present them as newly observed real-world attacks.
4. Show the observed-tool list and click an evidence ID to open the timeline.
5. Explain the difference between possible automation and AI assistance.
6. Show a mitigation plan: its triggering evidence, placement on real systems,
   and operational limitations. Recommendations are never applied automatically.
7. Use **Print / PDF** or **Export JSON** for a portable report.
8. Use **Generate report** only to assess the current database window. If the
   evidence/model/prompt are unchanged, the current saved result is reused.

Meeting wording: “We assess observable AI-related indicators, with supporting
evidence and alternative explanations. We do not claim reliable AI attribution
from command logs alone.” A negative result means no specific indicators in
the supplied window, not proof that AI was absent.

## Evidence and limitations

- Up to 100 command events, 60 authentication events, and 40 download events
  are queried separately, using actual event timestamps rather than session
  start times. The report discloses its historical window and sample counts.
- Authentication password fields are never selected. Commands and URLs may
  themselves contain secrets: operators must review captured data before
  submitting it to an external model. This is not a full redaction system.
- Inputs have a shared 42,000-character event budget, field limits, and
  truncation disclosure. Evidence IDs refer to source record IDs (C/A/D).
- Supported commands include retrieval, discovery, permission, interpreter,
  networking, and selected AI-client commands. Aliases, obfuscation, unusual
  wrappers, custom tools, and attacker-side-only processes may be missed.
- A command reference is not proof of successful execution. Accepted login
  means acceptance by Cowrie, not compromise of a production system.
- Fast commands, retries, and download/chmod/run sequences are not sufficient
  to identify AI. AI-client/API references can also be planted or fail to run.
- The model has no tools, command execution, web access, or binary inputs.
  Structured output and evidence-ID checks reduce formatting/reference errors;
  they do not guarantee semantic accuracy or eliminate prompt injection.
- True attribution/evaluation would require controlled human/script/AI trials
  and independent process/API telemetry. Unit tests are not a measured AI
  detection accuracy result. No precision/recall or calibrated probability
  is claimed.

## Report API and storage

- `GET /api/ai_summary`: read the latest saved report, or `{"report": null}`.
  It never queries the database or calls OpenAI.
- `POST /api/ai_summary`: collect the current evidence window, reuse an
  unchanged report, or explicitly generate a new one.
- `GET /api/ai_summary?download=1`: download the saved JSON report.
- `OPENAI_API_KEY` uses the existing Flask environment. `LOG_AI_MODEL` optionally
  overrides the existing `gpt-4.1-mini` default.
- Provider requests use a 90-second timeout, no automatic retries, a
  5,500-output-token limit, structured Pydantic parsing, and `store=False`.
  This storage flag is not a blanket provider-retention guarantee.
- Reports are written atomically to `infra/docker/log-ai-reports/`, a separate
  writable mount ignored by Git. Historical reports are retained by fingerprint;
  `latest.json` is the current snapshot. No automatic retention is implemented.
- Generation is serialized within the Flask process. Multi-process deployment
  would need shared locking and a spending/rate-limit policy (still backlog).
- Previous short browser-only cached summaries are not mistaken for the new
  structured report. No localStorage HTML is rendered.

## Verification and further evaluation

From `infra/docker`:

```
docker compose run --rm --no-deps flask_app python -m unittest discover -s tests -v
```

Tests cover known tool positions vs echoed names, ordinary automation without
AI attribution, explicit AI references without confirmed attribution, evidence
validation, bounded inputs, cache reuse, failures, and read-only GET behavior.
One ordinary synthetic scenario and one explicit AI-reference scenario are
in `tests/test_log_ai.py`; these are labelled test inputs, not real captures.

Live verification used 31 existing records (12 commands, 10 authentication
events, nine downloads). The report listed visible tools and returned
“No specific AI indicators.” A revised prompt was also checked to discourage
overstating lab traffic, a single authentication failure, or payload intent.
Repeat requests reused the cache. No new attack traffic was generated.

For a future empirical evaluation, collect consented, labelled sessions from
human operators, ordinary scripts, and AI agents. Hold out entire sessions,
measure false positives/negatives, and report an abstention category. Until
then, describe this as an evidence-based triage aid, not an AI detector.

## References

- [OpenAI structured outputs](https://developers.openai.com/api/docs/guides/structured-outputs)
- [NCSC: defending against agentic cyber attacks](https://www.ncsc.gov.uk/sites/default/files/2026-11/Familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks.pdf)
- [OpenSSH configuration manuals](https://www.openssh.org/manual.html)
- [Fail2ban](https://github.com/fail2ban/fail2ban)
- [Wazuh file integrity monitoring](https://documentation.wazuh.com/current/getting-started/use-cases/file-integrity.html)
- [Suricata overview](https://docs.suricata.io/en/latest/what-is-suricata.html)
