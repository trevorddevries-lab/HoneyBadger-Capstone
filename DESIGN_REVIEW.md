# Honeypot Badger design review backlog

Recorded 2026-11-12 (America/Los_Angeles) at the user's request for future
development sessions. These are recommendations from a source review, not
implemented changes or a penetration-test report. The user requested that
the feedback be retained, not that this backlog be implemented immediately.

## Preferences to preserve

- Keep the terminal-inspired visual design.
- Capture files automatically, but run Ghidra only for explicitly selected hashes.
- Generate AI reports only on explicit request; opening pages, polling, and
  viewing saved results must not consume AI tokens.
- Keep generated artifacts, logs, bytecode, reports, and request files out of Git.
- Update CHANGELOG.md as development proceeds.
- Containers were stopped after this review; do not restart them just to read code.

## Recommended implementation order

1. Management access and network isolation.
2. Artifact identification and session-to-artifact investigation links.
3. AI accuracy, evaluation, and enforceable spending controls.
4. Durable ingestion, retention, deployment reliability, and project cleanup.

## Security and containment

- Bind the dashboard to localhost by default; actual external reachability
  currently depends on the host firewall and network configuration.
- Add operator authentication, authorization, and CSRF protection. Restrict
  or remove the diagnostic /docker-test endpoint.
- Move unrestricted Docker socket access out of Flask into a narrowly scoped
  controller. Identify owned sensors by labels rather than name patterns.
- Separate attacker/capture networking from management and storage. Remove
  MySQL's published host port unless required and use a limited Flask DB account.
- Consider a collector so sensors do not need database credentials. Mount
  sensor configuration read-only and use deliberate log ownership instead of 0777.
- Keep Ghidra offline, nonroot, resource-limited, and supplied read-only inputs.
  Consider a disposable sandbox per job, exposing only that job's input/output.
- Add disk quotas, log rotation, retention policies, maximum sensor counts,
  and resource limits for dynamically created sensors. Preserve selected
  investigation evidence separately from disposable runtime data.
- Add browser security headers and use an appropriate application server
  before broader deployment. Lock dependencies and pin image versions/digests.

## Investigation usability

- Show original filename, detected type, capture URL/upload mechanism, sensor,
  session, first/last seen, repeat count, and analysis availability per artifact.
- Offer safe text inspection for HTML/scripts. Describe unsupported artifacts
  as not applicable to native binary analysis rather than offering repeated
  Ghidra jobs that will skip them. Do not render captured HTML as a live page.
- Shorten hashes in tables with copy/full-detail controls.
- Link source address -> session -> commands -> captured file -> analysis -> report.
- Add server-side log pagination, date/sensor/session filters, and command
  timestamps. Current log queries order by session start and cap results at 50.
- Show queue position, worker heartbeat, cancellation, and interrupted-job recovery.
- Report component health separately: Docker API response alone does not
  establish capture, MySQL, or worker health. Mark stale data clearly.
- Show connection instructions for each sensor; dynamic sensors currently
  have internal IPs but no published host SSH ports.
- Separate Start, Stop, and Remove; confirm removal with the sensor identity.

## AI quality and spending

- Concrete observed failure: the saved AI report for the known /usr/bin/true
  test fixture (SHA-256 b381cc8c55ec524b9fa92897f0882e855357468b4a763519cec47e05994d61ff)
  describes a SHA hashing utility with High confidence. Existing evidence-ID
  checks establish that references exist, not that claims follow from them.
- Separate observations, hypotheses, and unknowns. Model confidence is not
  verified certainty, and low estimated threat does not establish safety.
- Expand static evidence with imports, sections, entry point, and selected
  code references. Evaluate purpose identification against known benign fixtures.
- Bring log AI reporting up to the binary path's structured validation,
  bounded input, and untrusted-evidence separation. Treat prompt injection
  defenses as layered controls, not a guarantee from instructions alone.
- Make log report generation POST-only; it currently uses a side-effecting GET.
- Add an AI-enabled switch, rate/budget limits, usage records, evidence preview,
  and persisted/versioned log reports. Keep saved-report reads free of generation.

## Reliability and maintainability

- Separate ingestion from Ghidra processing: a long job currently pauses
  event ingestion. Persist read checkpoints across restarts.
- Isolate malformed-file failures so one file cannot delay the entire queue.
- Replace repeated whole-directory scans/file rewrites with an indexed
  catalogue and durable job state as data volume grows.
- Choose one ingestion model; retire or clearly label the older Database_Parser.py
  and LogParser.py paths and placeholder directories.
- Expand the root README with architecture, setup, supported workflows,
  recovery steps, and the distinction between capture, local analysis, and AI.
- Add health-based startup checks and database migrations. Expand tests for
  queue recovery, malformed logs, access control, and spending enforcement.

## Supporting guidance

- Docker: https://docs.docker.com/engine/security/
- Flask: https://flask.palletsprojects.com/en/stable/web-security/
- OWASP: https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
