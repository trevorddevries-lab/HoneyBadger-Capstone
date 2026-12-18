# Honeypot Badger

Honeypot Badger is a Docker-based capstone research platform for capturing SSH
attacker activity, investigating sessions and downloaded files, and producing
evidence-linked defensive reports. Developed by Trevor De Vries and Eric Johnson.

Cowrie provides an emulated target, MySQL stores session evidence, Flask serves
the investigation console, and Ghidra supplies static executable analysis.
OpenAI is used for explicitly requested log and binary reports.

**Capture is automatic. Ghidra analysis and AI report generation are manual.**
Opening pages, refreshing the artifact list, and reading saved reports do not
generate AI reports. The platform does not automatically apply mitigations or
execute captured programs on the host.

## Contents

- [Features and scope](#features-and-scope)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [First-time setup](#first-time-setup)
- [Daily operation](#daily-operation)
- [Using the console](#using-the-console)
- [Controlled capture walkthrough](#controlled-capture-walkthrough)
- [Data, configuration, and persistence](#data-configuration-and-persistence)
- [API reference](#api-reference)
- [Tests](#tests)
- [Troubleshooting](#troubleshooting)
- [Security and limitations](#security-and-limitations)
- [Repository map and development history](#repository-map-and-development-history)

## Features and scope

- Capture SSH connections, authentication attempts, shell commands, and file
  transfer evidence through Cowrie. The current Compose file publishes SSH;
  Telnet is not enabled as a host-facing service.
- Inspect a live sensor fleet, session counts, command counts, and source IPs.
- Filter the latest displayed command records by address, command, or timestamp.
- Deploy additional Cowrie sensors from the console and remove managed sensors.
- Save downloaded/uploaded artifacts under content-based SHA-256 filenames.
- List captured hashes without automatically analyzing them.
- Manually request Ghidra analysis for supported native executables; inspect
  metadata, architecture, function names/addresses, and extracted strings.
- Generate detailed AI log reports with observed tools, attack-stage findings,
  possible AI-related indicators, automation assessment, mitigation-tool plans,
  limitations, and a clickable evidence timeline. Print/save as PDF or export JSON.
- Generate separate AI interpretations of a selected executable's Ghidra export.
- Retain reports and reuse current cached results to avoid repeat model requests.
- Present a persistent decoy filesystem through the original Cowrie sensor.

Cowrie emulates interactions. A command or accepted login in a capture does not
prove successful execution or compromise of a production host. AI assessments
can be wrong; they are investigation aids requiring human review. In particular,
shell logs do not reliably prove that an attacker used AI.

## Architecture

```mermaid
flowchart LR
    T[Authorized lab client] --> C[Cowrie SSH sensor]
    C --> M[(MySQL session evidence)]
    C --> L[JSON logs and captured files]
    U[Operator browser] --> F[Flask console]
    F --> M
    F --> L
    F --> Q[Explicit Ghidra request]
    Q --> G[Offline Ghidra worker]
    L --> G
    G --> R[Static reports and job status]
    R --> F
    F -->|Explicit AI generation only| O[OpenAI API]
    F --> A[Saved AI reports]
    F --> D[Docker sensor management]
```

There are five Compose services. The AI engine is application code inside Flask
calling an external API, not a sixth container.

| Service / container | Role | Default address or exposure |
| --- | --- | --- |
| `cowrie` / `cowrie_honeypot` | Original emulated SSH sensor | `192.168.10.18`; host port `2222` |
| `attacker` / `attacker_machine` | Ubuntu container for authorized lab interaction | `192.168.10.19`; no host port |
| `flask_app` | Console, reporting, and sensor management | `192.168.10.20`; host port `9001` |
| `mysql_db` | Cowrie database and persistent records | `192.168.10.21`; host port `3306` |
| `ghidra_analyzer` | Sequential, explicitly queued static analysis | No network; 4 GiB memory and 2 CPU limit |

The bridge network is named `honeypot_network` and uses `192.168.10.0/24`.
Additional sensors are named `cowrie_1`, `cowrie_2`, etc., with addresses allocated
from `.22` onward. Host port bindings currently listen on all host interfaces;
the addresses above are not a guarantee of local-only access.

## Requirements

- Docker Engine with Docker Compose v2, or Docker Desktop running **Linux containers**.
- Available host ports `2222`, `9001`, and `3306`, and a non-conflicting Docker subnet.
- Enough Docker memory/disk for MySQL, Flask, Cowrie, and the Ghidra image. Ghidra
  alone is limited to 4 GiB, so allocate additional memory for the remaining services.
- Internet access for the initial image/dependency builds. The Ghidra image downloads
  and checksum-verifies its distribution during the build; the analysis worker is offline.
- An OpenAI API key with access to the configured model for new AI reports.
  Capturing activity, viewing telemetry, and running Ghidra do not need an API key.
- An SSH/SFTP client for interacting with the honeypot. Host Python is optional,
  needed only for the standalone worker tests or older parser utilities.

Use a controlled lab environment and clients you own or are authorized to test.
This checkout is a development/research prototype, not a hardened public service.

## First-time setup

### 1. Open the Compose directory

From the repository root:

```powershell
cd infra/docker
docker version
docker compose version
```

Run the subsequent Compose commands from `infra/docker`. On macOS/Linux the
same Compose commands apply. Alternatively, use `docker compose -f
infra/docker/docker-compose.yml ...` from the repository root.

### 2. Configure the local environment

Create a plain-text file named `.env` in `infra/docker` if one does not exist.
Do not overwrite an existing key. Example contents:

```dotenv
OPENAI_API_KEY=replace-with-your-local-api-key
LOG_AI_MODEL=gpt-4.1-mini
BINARY_AI_MODEL=gpt-4.1-mini
```

To use capture and local analysis without AI, leave `OPENAI_API_KEY` empty.
The `.env` file itself must still exist because Compose references it.

`HOST_PROJECT_DIR` is optional: Flask normally derives the host's `infra/docker`
directory from its `/app` bind mount. It is used for dynamically created sensors.
If discovery fails, set this variable to the absolute directory as understood by
the Docker daemon. Docker Desktop on Windows may require its daemon-visible
`/run/desktop/mnt/host/c/.../infra/docker` path. Recreate Flask after changing
environment values; restarting alone does not reload its container environment.

Keep `.env` local. A ZIP operation can include ignored files even when Git does not.

### 3. Check the filesystem assets

The original sensor mounts `cowrie-state/fs.pickle` and `cowrie-honeyfs/` from
this checkout. Ensure the pickle is an actual file and the decoy directories
are present before starting Docker. Do not load replacement pickle files from
untrusted sources or put real credentials/personal data into decoy documents.

### 4. Build and start

```powershell
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

The first build takes longer because it installs dependencies and downloads
Ghidra. Database initialization may continue after the container reports `Up`.
The SQL initialization script runs when MySQL creates an empty data directory,
not every time the project starts.

Open [Honeypot Badger](http://localhost:9001/). For startup problems:

```powershell
docker compose logs --tail 100 mysql_db cowrie flask_app ghidra_analyzer
```

## Daily operation

All commands in this section assume `infra/docker` is the working directory.

| Task | Command |
| --- | --- |
| Start existing services | `docker compose up -d` |
| Build after dependency/Dockerfile changes | `docker compose up -d --build` |
| Show running and stopped project services | `docker compose ps --all` |
| Follow application logs | `docker compose logs -f flask_app` |
| Reload Flask templates/Python after editing | `docker compose restart flask_app` |
| Apply changed `.env` values or mounts | `docker compose up -d --force-recreate flask_app` |
| Stop the five Compose services | `docker compose stop` |
| Remove Compose containers/network while retaining named data volumes | `docker compose down` |

Flask runs without debug auto-reloading. Python/template changes generally need
a restart; static CSS/JavaScript changes need a browser refresh. Do not use
`docker compose down -v` unless you intentionally want to delete database volumes.

**Additional sensors created in the UI are not Compose services.** Stop them
separately by their exact container names, for example:

```powershell
docker stop cowrie_1 cowrie_2
```

Only include names that actually exist. The UI's Remove action deletes a managed
container rather than merely stopping it. Shared downloaded files, host logs,
database records, and saved reports remain; anonymous container-local state is
not a substitute for a backup. The original sensor is protected from UI removal.

PowerShell and Bash convenience scripts live in `Scripts/`. From `infra/docker`,
use `./Scripts/run.ps1` or `bash Scripts/run.sh` only after the initial build.
They use a fixed startup delay, not readiness checks. Their stop counterparts
stop the five fixed container names and do not discover dynamically created sensors.

## Using the console

### Command center - `/`

View deployed/running sensor counts, completed Ghidra job counts, and the number
of currently running analysis jobs. The card labelled Analysis queue currently
counts **running** jobs, not all waiting requests.

Use **Deploy sensor**, review the dialog, and confirm creation. The new sensor
receives an internal Docker IP and shares capture configuration/download storage.
Its logs have a separate directory. Additional sensors do not currently publish
their own host SSH ports; connect from a container on `honeypot_network`.
The original sensor's extra decoy filesystem mounts are not copied to dynamic sensors.

### Telemetry - `/dashboard`

Inspect sensor state, the top ten source IPs by session count, and command counts
per source. These are session/command statistics, not confirmed successful attacks.
The API connection indicator checks the Docker-backed sensor endpoint; it is not
a health check of every capture, database, and worker component.

### Event stream - `/logs`

The table refreshes every five seconds and shows up to 50 joined session/command
records. The filter searches only those loaded rows, not the entire database.
Its timestamp is the session start time. A blank command can represent a session
with no input. AI log reports separately use actual event timestamps.

### Threat intelligence / AI log analysis - `/ai`

1. Capture some activity, then open the page. A saved report loads without an API call.
2. Select **Generate report** to assess the current evidence window explicitly.
3. Review the executive assessment, likely objective, observed tools, attack-stage
   findings, AI-related indicators, separate automation assessment, and mitigation plans.
4. Click an evidence ID to open the chronological source-evidence appendix.
5. Use **Print / PDF** through your browser or **Export JSON** to save the report.

The input window contains up to 100 command records, 60 authentication records,
and 40 download records, bounded by an input-size budget. The report states its
window and counts; a small historical dataset may span months. Authentication
password fields are excluded, but secrets embedded in commands/URLs are not
automatically redacted.

Mitigation recommendations reference an allowlisted catalogue of OpenSSH
hardening, Fail2ban, Wazuh, and Suricata, with official documentation and caveats.
They apply to protecting real systems and are never automatically installed/applied.

AI-client/API/SDK references may support **possible AI-related indicators**.
Ordinary scripts, rapid commands, retries, or polished syntax do not prove AI use.
The product is not a validated AI-authorship detector and provides no measured
detection accuracy or calibrated AI probability.

Generation defaults to `gpt-4.1-mini`, with a 90-second timeout and a 5,500-output-token
limit. Unchanged evidence/model/prompt reuses the current saved report. New
evidence can result in a paid API request when you explicitly generate again.
See [the full log-report guide](infra/docker/flask/LOG_AI.md).

### Binary Lab - `/binary-analysis`

1. Open the captured SHA-256 inventory. Discovery/listing does not start analysis.
2. Select **Run Ghidra** beside a hash to request local static analysis.
3. Watch `queued` and `running`; processing is sequential, with polling about every
   three seconds. A completed job offers **Open report / AI**.
4. Open the report to inspect identity, exported functions, and strings.
5. Optionally select **Generate AI Report** for that executable. This is a separate,
   explicitly requested OpenAI call using bounded Ghidra evidence, not raw binary bytes.

| Status | Meaning / action |
| --- | --- |
| `not_analyzed` | Saved artifact; no job has run. Request one if needed. |
| `queued` | A manual request is waiting for the worker. |
| `running` | Ghidra is processing the selected file. |
| `complete` | A static JSON report is available. |
| `skipped` | Unsupported format or size limit; the original artifact is retained. |
| `failed` | Hash validation, timeout, import, or another analysis error. Inspect the job log and retry after addressing it. |

The worker recognizes ELF, PE, and selected Mach-O signatures. It checks the
file's content hash, uses a temporary project, permits up to 50 MiB per sample,
and enforces a 300-second job timeout. The export includes up to 1,000 functions
and 1,000 strings, not full decompilation or runtime behavior.

HTML responses (including 404 pages), shell scripts, archives, and other unsupported
files can appear in the inventory. They are retained but skipped by this native
executable pipeline. The current UI does not provide a general text-artifact viewer.

Binary AI reports use up to 120 strings and 120 function names within a shared
budget, a 60-second provider timeout, and a 2,500-output-token limit. Current
per-hash reports are reused; changed source/model/prompt invalidates the cache.
See [binary AI reporting](infra/docker/flask/BINARY_AI.md) and
[manual Ghidra analysis](infra/docker/ghidra/README.md).

## Controlled capture walkthrough

Connect from the host to the original sensor:

```powershell
ssh -p 2222 root@127.0.0.1
```

Cowrie's configured user database determines accepted logins; its emulated accounts
are separate from your host and MySQL accounts. The integration test uses a lab
login, but do not assume every password is accepted by every Cowrie version/configuration.
If SSH reports a changed host key after recreating a sensor, verify that it is
your local test target before updating that client's known-host entry.

Inside the emulated shell, try harmless discovery commands:

```sh
whoami
uname -a
ls -la
exit
```

Then inspect Event stream, Telemetry, and the AI log report. To capture a known
benign executable, place your own test file in the local working directory and use:

```powershell
sftp -P 2222 root@127.0.0.1
```

At the SFTP prompt:

```text
put demo-binary /tmp/demo-binary
bye
```

Replace `demo-binary` with your known benign ELF/PE/Mach-O test file. The captured
hash should appear in the Binary Lab, where you can manually run Ghidra. Uploading
a file does not execute it and does not generate AI reports.

For an additional sensor, use its shown internal IP from an authorized client
on `honeypot_network`; host access is not automatically configured. For example,
`docker compose exec attacker bash` opens the Ubuntu lab client, but it does not
guarantee an SSH client is installed in that stock image.

Cowrie also captures supported in-shell downloads. Its installed version may
block private/loopback destination addresses. A failed transfer with no saved
bytes cannot yield a binary report; some HTTP error responses are saved as HTML.
The optional integration test uses a temporary benchmark-address network for
a harmless HTTP fixture; see the Ghidra guide. Do not weaken outbound safeguards
just to fetch arbitrary samples.

## Data, configuration, and persistence

Paths below are relative to `infra/docker` unless noted otherwise.

| Location | Contents / persistence |
| --- | --- |
| Named volume `mysql_data` | Database files; Compose usually prefixes the actual volume name with the project name. |
| `Scripts/mysql.sql` | Initial Cowrie schema: sessions, auth, input, downloads, sensors, and related records. |
| `cowrie.cfg` | MySQL output, JSON logging, and capture paths. |
| `cowrie-logs/` | Original sensor logs plus subdirectories for dynamic sensors. |
| `cowrie-downloads/<sha256>` | Captured file bytes, deduplicated by content. |
| `cowrie-state/fs.pickle` | Original sensor's mounted emulated filesystem structure. |
| `cowrie-honeyfs/` | Decoy documents, account lists, scripts, and application configuration. Treat contents as deliberately exposed lab data. |
| `ghidra/requests/<sha256>.json` | Explicit pending analysis request markers; removed after processing. |
| `ghidra/output/<sha256>.json` | Completed Ghidra exports. |
| `ghidra/output/jobs/` | Per-hash job status and analyzer logs. |
| `ghidra/output/events/` | Selected command and transfer events copied from Cowrie JSON logs. |
| `binary-ai-reports/<sha256>.json` | Persisted AI interpretations of static reports. |
| `log-ai-reports/` | Fingerprinted historical log reports and `latest.json`. |

Stopping containers retains this data. Back up both MySQL data (using a proper
database backup procedure) and relevant host directories before moving or resetting
the lab. No automatic backup or retention system is implemented. Generated
captures, reports, request markers, logs, bytecode, and `.env` are ignored by Git;
ignore rules do not remove previously tracked files or sanitize ZIP archives.

Default worker settings can be overridden through the **Ghidra service environment**:
`ANALYSIS_TIMEOUT`, `MAX_SAMPLE_BYTES`, `SAMPLE_DIR`, `OUTPUT_DIR`, `COWRIE_LOG_DIR`,
and `ANALYSIS_REQUEST_DIR`. Adding them to Flask's `.env` alone does not configure
the worker. Directory changes must match the container mounts. Internal report
path overrides likewise need coordinated route/mount changes; the defaults are
the supported standard layout.

For deliberate regeneration of a completed analysis, first back up the saved
results. Existing completed Ghidra reports are reused, so a fresh run requires
removing that hash's static report and requesting analysis again. Removing only
its job-status JSON does not override an existing static report. Binary AI
regeneration of unchanged evidence requires removing only that hash's AI cache.
The log cache reuses only a matching current snapshot; archived reports remain
on disk. There is no in-app report-history browser or universal reset button.

## API reference

These endpoints currently have no operator authentication; keep access restricted.
`<sha256>` means a lowercase, 64-character captured content hash.

| Method and path | Purpose |
| --- | --- |
| `GET /api/hps` | List Cowrie-named containers and their state/IP. |
| `POST /api/cowrie` | Create and start a managed sensor. |
| `DELETE /api/cowrie/<name>` | Force-remove a managed `cowrie_<number>` container. |
| `GET /api/logs` | Up to 50 session/command rows. |
| `GET /api/top_ips` | Top ten source addresses by session count. |
| `GET /api/summary` | Command counts grouped by source. |
| `GET /api/capture_events` | Recent selected command/transfer events, capped at 100. |
| `GET /api/binaries` | Captured-file inventory and job state; no analysis side effects. |
| `POST /api/binary/<sha256>/analyze` | Explicitly queue Ghidra; usually HTTP 202, or 200 if a report exists. |
| `GET /api/analysis_jobs` | Saved Ghidra job states. |
| `GET /api/ai_summary` | Read the saved log report, or `{"report": null}`. |
| `POST /api/ai_summary` | Explicit log-report generation or cache reuse. |
| `GET /api/ai_summary?download=1` | Export the saved log report as JSON. |
| `GET /api/binary/<sha256>/ai-report` | Read a current saved binary AI report. |
| `POST /api/binary/<sha256>/ai-report` | Explicit binary AI generation or cache reuse. |
| `GET /docker-test` | Development Docker diagnostic; exposes container information. |

## Tests

Flask/report unit tests mock the model provider and do not make paid API calls.
With Flask already running, from `infra/docker`:

```powershell
docker compose exec flask_app python -m unittest discover -s tests -v
```

With the main Flask service stopped, build its image if needed and use a disposable
container. Do not run this variant alongside another container using its static IP:

```powershell
docker compose build flask_app
docker compose run --rm --no-deps flask_app python -m unittest discover -s tests -v
```

Worker unit tests use host Python and the standard library. From the repository root:

```powershell
python -m unittest discover -s infra/docker/ghidra -p test_worker.py -v
```

`ghidra/integration_test.py` is an optional live Docker test requiring Paramiko,
the running services, and a temporary network arrangement described in the
[Ghidra guide](infra/docker/ghidra/README.md). It captures a harmless system
executable, explicitly requests Ghidra, checks the report, then checks a dynamic
sensor's SFTP upload. It creates/removes a test sensor and retains test capture
data. It does not request AI generation. Unit-test success is not a measured
AI-detection accuracy result.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Docker socket/engine unavailable | Start Docker Desktop, select Linux containers, and confirm `docker version` can reach the server. |
| Port already in use | Check other containers/apps using `2222`, `9001`, or `3306`; adjust the relevant host mapping if needed. |
| Network creation fails | Check for an existing conflicting `honeypot_network` or a route overlapping `192.168.10.0/24`. Changing this subnet also requires updating Flask's allocation constants. |
| Cowrie mount fails | Confirm `cowrie-state/fs.pickle` is a file, not an accidentally created directory, and that the checkout is shared with Docker Desktop. |
| Dashboard loads but logs fail | Check MySQL readiness, Cowrie's MySQL output logs, and consistency between Compose, Cowrie, and Flask database settings. The app currently hardcodes its development DB account. |
| Empty logs or hashes | Generate an authorized SSH/SFTP session; check `cowrie-logs` and `cowrie-downloads`. Discovery cannot reconstruct files that were never captured. |
| Dynamic sensor creation fails | Check Docker socket access, host bind-path discovery, directory permissions, and unused IP/name availability. |
| Dynamic sensor is unreachable from host | Only the original sensor has a published host SSH port by default; use an internal lab client. |
| Ghidra remains queued | Check `docker compose logs --tail 100 ghidra_analyzer`, request-directory sharing, and whether another job is running. |
| Ghidra skipped an artifact | Check format and size. HTML, scripts, and archives are not supported native executables. |
| Ghidra failed | Inspect `ghidra/output/jobs/<sha256>.json` and `.log` for hash mismatch, import errors, timeouts, or filesystem permissions. |
| AI key/model error | Check the local `.env`, model access, and recreate Flask after changing environment values. Never paste keys into issue reports. |
| No new AI report appears | Verify captured evidence exists, check the UI error, and allow for the provider timeout. Incomplete/refused/invalid responses are not saved as successful reports. |
| Old report appears | Saved results are snapshots. Check the stated evidence window and generation time; explicitly generate to assess the current log window. |
| UI changes do not appear | Restart Flask for Python/templates; refresh browser assets for CSS/JS. |

## Security and limitations

Current deployment hardening remains incomplete: Flask has Docker socket access,
the management/report APIs lack authentication and rate/budget enforcement,
the database uses development credentials, and capture/management/database services
share a network. The Flask container uses the development server. Do not expose
the management console or database publicly. Restrict host bindings/firewall
access for demonstrations and never share credential-bearing archives.

Ghidra containment includes no networking, a nonroot user, read-only samples,
dropped capabilities, and resource/time limits. Those controls reduce risk;
they do not make parsing hostile files risk-free. All displayed evidence and
AI text must remain untrusted, even when it has valid references.

Other known limits include manual retention, filesystem-based job state,
ingestion pausing during a Ghidra job, incomplete support for obfuscated/custom
tool identification, limited provenance navigation, and no automatic real-world
mitigation. See [the design review backlog](DESIGN_REVIEW.md).

## Repository map and development history

```text
README.md                         Product and operations guide
CHANGELOG.md                      Development history and source notes
DESIGN_REVIEW.md                   Usability/security backlog
backend/, honeypot/               Earlier placeholder directories
infra/
  Database_Parser.py              Standalone JSON-array importer/alert-rule prototype
  LogParser.py                    Earlier parser scaffold with unimplemented rules
  docker/
    docker-compose.yml           Five-service lab configuration
    cowrie.cfg                   Capture/database configuration
    cowrie-honeyfs/               Decoy file contents
    cowrie-state/                 Original sensor filesystem assets
    Scripts/                     Startup/shutdown helpers and initial SQL schema
    flask/
      app.py                     Routes, DB queries, Docker management
      log_ai.py                  Evidence-linked log reports
      binary_lab.py              Artifact inventory and manual queue requests
      binary_ai.py               AI interpretation of static exports
      templates/, static/        Terminal-style console and browser scripts
      tests/                     Flask/report tests
      LOG_AI.md, BINARY_AI.md     Detailed reporting guides
    ghidra/
      Dockerfile, worker.py      Offline static-analysis worker
      scripts/ExtractAnalysis.java
      test_worker.py, integration_test.py
      README.md                  Worker and live-test notes
```

The older parser scripts are not launched by Compose and their separate
`logs`/`alerts` tables are not the dashboard's primary data source. They expect
JSON arrays, whereas Cowrie JSON logging uses individual JSON lines; do not treat
them as drop-in live ingestion services.

Development began in early 2026, with a working capture/database/dashboard/AI
prototype during spring, sensor management and Ghidra integration in autumn,
and deeper evidence-linked reporting in December. See [CHANGELOG.md](CHANGELOG.md)
for dated milestones, the historical report evidence, and differences between
early screenshots and the current product. Entries document development, not
formal production releases or certified security/AI-detection results.
