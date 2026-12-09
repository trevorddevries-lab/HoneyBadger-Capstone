# Changelog

Record development changes and their verification here as work progresses.
Dates use America/Los_Angeles. Unreleased entries describe local changes;
they do not imply a published release or Git commit.

## Unreleased

### 2026-12-08 — Expanded AI attack reports for final meeting

- Replaced the short command-only AI summary with an evidence-linked attack
  investigation report in Threat intelligence (`/ai`); binary analysis behavior
  remains unchanged.
- Added bounded collection of up to 100 commands, 60 authentication events,
  and 40 downloads using event timestamps. Authentication password fields are
  excluded; commands/URLs can still contain sensitive content.
- Added a conservative observed-tool inventory, attack-stage findings, objective,
  event timeline, source/session coverage, mitigation-tool plans with official
  documentation, next steps, and explicit limitations.
- Separated possible automation from possible AI-related indicators. Explicit
  AI-client/API/SDK references can support a possible indicator, never confirmed
  authorship. Ordinary automation and echoed AI brand names are not sufficient.
- Added structured output, evidence-reference validation, input/output bounds,
  provider timeouts, and separate on-demand POST generation. GET only retrieves
  saved reports and cannot spend tokens. Unchanged evidence reuses the cache.
- Added persistent Git-ignored log reports, Print/PDF controls, and JSON export.
  Updated report rendering to preserve untrusted input as text.
- Added feature documentation and final-meeting talking points in
  `infra/docker/flask/LOG_AI.md`. No empirical AI-detector accuracy is claimed.
- All 30 Flask/report tests passed, including new AI-indicator, tool parsing,
  evidence, cache, error, and read-only retrieval checks. JavaScript syntax and
  whitespace checks passed.
- Verified two bounded live report generations (initial and refined policy)
  against 31 existing historical records. Both returned no specific AI indicators;
  repeat requests reused saved output. No new attack traffic was generated.
- Verified the saved report, clickable evidence timeline, and JSON download in
  the browser. Temporary preview/database services were stopped after checks.

### 2026-11-15 — All running Docker containers stopped

- Stopped every running Docker container at the user's request and verified
  `docker ps` lists none. Containers and persistent data were retained.

### 2026-11-15 — Development services started

- Started all five project containers with `docker compose up -d` at the
  user's request and confirmed each reports `Up`.
- Verified the local binary-analysis page responds with HTTP 200.

### 2026-11-12 — Review feedback preserved and services stopped

- Saved the usability/security review, priorities, and development preferences
  in DESIGN_REVIEW.md for future sessions. Recommendations remain a backlog;
  no review fixes were implemented in this housekeeping step.
- Ran `docker compose stop` and confirmed all five project containers report
  `Exited`. Captured data, volumes, and reports were preserved.

### 2026-11-12 — Services stopped after manual-analysis verification

- Stopped all five project containers at the user's request and confirmed
  each reports `Exited`. Containers, volumes, captured artifacts, and saved
  reports remain preserved for the next development session.

### 2026-11-12 — Explicit per-hash binary analysis

- Replaced automatic Ghidra discovery/analysis with a captured-hash inventory
  and an explicit **Run Ghidra** action. Discovery, page loads, and polling
  never queue analysis; the offline worker processes only requested hashes.
- Added a shared request directory, inventory and queue endpoints, job-state
  polling, and per-hash controls for opening completed reports or retrying
  failures. Existing reports are reused.
- Stopped automatically selecting the latest report when entering the lab.
  AI generation remains a separate explicit action, now labeled as using
  tokens. Viewing saved results does not call OpenAI. Capture/event ingestion
  continues automatically without analysis or AI generation.
- Verified with a new harmless fixture that it stayed unanalysed until a
  manual browser request, then completed in Ghidra. Confirmed that opening
  its report left AI generation pending and created no AI report. Removed
  only that temporary fixture and its generated Ghidra files after testing.
- All 19 tests passed (15 Flask/report tests and four worker tests), including
  new checks for discovery without side effects and requested-hash-only jobs.
- Updated pipeline documentation and the integration test for explicit queuing;
  rebuilt and deployed the changes locally. No live OpenAI requests were made
  during this change.

### 2026-11-12 — Terminal-inspired frontend redesign

- Replaced the five standalone page layouts with a shared console shell,
  persistent navigation, terminal breadcrumbs, local clock, and an API
  connection indicator. Added a charcoal theme with lime and cyan accents,
  monospace data views, and responsive desktop/mobile layouts.
- Rebuilt the command center with live sensor and analysis counts, fleet
  controls, state badges, and shortcuts to investigation workflows.
- Reworked telemetry tables to accurately label sensor state, session counts,
  and command counts. Removed the misleading success/failure presentation
  that expected a field the summary endpoint does not return.
- Added client-side filtering, refresh timestamps, record counts, and
  empty/error states to the event stream.
- Restyled log assessments and binary reports. Binary evidence inventories
  and recent capture events now use collapsible panels with bounded scroll
  areas; saved AI reports and report selection remain available.
- Rendered dynamic table and log-assessment content as text. Browser-cached
  log assessments now store JSON rather than HTML.
- Added loading/error feedback to sensor controls and keyboard focus handling
  for their dialogs. Opening the deployment dialog does not create a sensor.
- Verified live navigation, telemetry, event filtering, the deployment dialog
  and cancellation, and saved binary reports in the browser. Inspected mobile
  layouts at 390px and confirmed the binary page has no horizontal page overflow.
- Existing 11 binary-report tests, JavaScript syntax checks, and whitespace
  checks passed. Reloaded Flask to serve the new templates; services stay running.

### 2026-11-12 — Local services restarted

- Rebuilt the application images and started all five Compose services at the
  user's request. Verified the binary-analysis page returns HTTP 200 and
  includes the AI report controls.

### 2026-11-12 — AI reports for captured executables

- Added on-demand AI binary reports to the binary-analysis page, alongside
  the selected executable's Ghidra results. Reports include likely purpose,
  threat level, confidence, cited findings, recommendations, and limitations.
- Reused the existing OpenAI configuration and `gpt-4.1-mini` default, with
  an optional `BINARY_AI_MODEL` override. Only bounded Ghidra evidence is
  submitted, rather than raw executable bytes or unrelated honeypot logs.
- Added structured response parsing and evidence-ID validation. Untrusted
  strings and model output render as text; incomplete responses, refusals,
  and provider failures are not saved as reports.
- Added persistent reports in a separate writable, Git-ignored directory;
  Ghidra output remains read-only. Cache fingerprints include source content,
  model, and prompt version. Repeated requests reuse saved reports.
- Added read/generate endpoints, a 60-second provider timeout, no automatic
  retries, a bounded output size, and request serialization within Flask.
- Added documentation in `infra/docker/flask/BINARY_AI.md` and 11 tests,
  all passing in a disposable container.
- Verified one real API generation using the previously captured harmless
  system executable. The report returned HTTP 200, included three findings,
  and was retrieved successfully from the saved cache.
- Kept the five main project services stopped; verification used disposable
  containers that were removed afterward.

### 2026-11-12 — Generated artifact tracking cleanup

- Removed the captured download, generated `test-analysis.json`, and
  `test-binary` from Git's index using `git rm --cached`; local copies remain.
- Confirmed capture directories and generated output are ignored, along with
  Python bytecode and `__pycache__` directories. No Cowrie logs or Python
  bytecode were tracked in the current index.
- This stages removal from the next commit; existing Git history is unchanged.

### 2026-11-12 — Development environment stopped

- Stopped all five project services with `docker compose stop` at the user's
  request. Confirmed every service reports `Exited` with `docker compose ps --all`.
- Containers, volumes, captured files, and analysis reports were retained.

### 2026-11-12 — Automatic Cowrie capture analysis

#### Added

- A polling Ghidra worker that discovers finalized SHA-256-named Cowrie
  artifacts, snapshots and validates their contents, and analyzes native
  ELF, PE, and Mach-O executables without executing them.
- Persistent per-hash job status, analyzer logs, and JSON reports, with
  deduplication across captures and worker restarts. Interrupted running
  jobs restart; completed, failed, and skipped jobs require manual retry.
- Sequential analysis with a 300-second timeout and a 50 MiB sample limit.
  Timeout handling terminates the analysis process group.
- Persistent capture of command-input and download/upload events, including
  attempts for which no analyzable bytes are available.
- Report selection and recent capture events on the binary-analysis page,
  plus `/api/analysis_jobs` and `/api/capture_events` endpoints.
- Worker unit tests, a disposable-container integration test, and setup,
  coverage, and retry documentation in `infra/docker/ghidra/README.md`.

#### Changed

- Compose now builds the Ghidra image and starts the worker automatically;
  the image includes Python. Existing offline analysis containment remains.
- Explicitly enabled Cowrie JSON logging and configured shared download
  and log paths. Corrected the original sensor's log bind mount.
- Dynamically created sensors now share captured downloads and use separate
  log directories. Flask has a shared log mount to prepare those directories
  with permissions that allow Cowrie's nonroot user to write logs.
- Replaced Flask's hardcoded Mac project path with an environment override
  or host bind-mount discovery, including Windows Docker Desktop mapping.
- Stop scripts now include the Ghidra analyzer.
- Added ignore rules for captured downloads, Cowrie logs, and generated
  analysis output. These rules do not remove files already tracked by Git.

#### Verified

- Three worker unit tests passed: hash mismatch rejection, retention and
  skipping of scripts without execution/retry, and partial-log handling
  with event deduplication after restart.
- Live Docker test served a harmless system `true` executable, downloaded
  it through Cowrie SSH, attempted execution in Cowrie's emulated shell,
  and confirmed automatic Ghidra analysis and Flask report rendering.
  The report contained 136 functions and 157 strings.
- Repeated capture reused the existing analysis job.
- SFTP upload through a dynamically created Cowrie sensor reached the
  shared capture pipeline; its upload event was verified.
- Tested a missing HTTP endpoint and recorded transfer/command activity.
  The installed Cowrie version retained the HTTP 404 response body as an
  artifact; the worker skipped that non-native content.
- Compose configuration validation, Flask Python syntax checking, and
  `git diff --check` passed.
- Removed the temporary benchmark-address test network and temporary
  sensors. Left the five main Compose services running.

#### Known limitations

- Commands referencing missing or emulated files cannot produce a binary
  report without actual captured bytes. The pipeline records those attempts.
- Scripts, archives, and unsupported formats are retained but skipped by
  native executable analysis; archives are not unpacked.
- Download capability and outbound restrictions remain controlled by
  Cowrie. No independent URL fetcher was added.
- Capture logs, event records, and reports need manual retention management.
- Authentication, database exposure, and credential management were deferred
  at the user's request; this change does not resolve those earlier findings.
