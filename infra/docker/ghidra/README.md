# Manual capture analysis

From `infra/docker`, run `docker compose up -d --build`.

Cowrie retains downloads/uploads in `cowrie-downloads`. The offline Ghidra
worker polls explicit requests every three seconds. In the Binary Lab,
select **Run Ghidra** beside a captured hash to queue local analysis. The
worker copies that artifact into a temporary project, validates its hash, and imports native
ELF, PE, and Mach-O executables. Nothing executes a captured program.
One job runs at a time, with a 300-second timeout and a 50 MiB file limit.
Other file types (including shell scripts) remain saved and receive a
`skipped` status rather than misleading binary analysis.

Reports are `output/<sha256>.json`; status and analyzer output are in
`output/jobs/<sha256>.json` and `.log`. Completed, failed, and skipped jobs
are not automatically retried. To retry a job after fixing its cause,
click **Retry Ghidra** beside the hash in the Binary Lab.
Interrupted running jobs resume on worker restart.

Visit `/binary-analysis` to list captured hashes, request analysis, open reports, and inspect recent commands and
transfer events. `/api/analysis_jobs` and `/api/capture_events` expose status
and the most recent 100 captured events. Full matching events are retained
under `output/events`; original Cowrie logs remain in `cowrie-logs`.

Both the original sensor and sensors created from Flask share the downloads
directory. Dynamic sensors have separate log directories. Flask derives the
host directory from its Docker bind mount; `HOST_PROJECT_DIR` can override it
with the host's absolute `infra/docker` path.

## Coverage limits

Cowrie emulates a shell: typing an executable name is not evidence that its
real file exists. All command-input events and download/upload events are
recorded. Actual captured bytes appear in the inventory even if no execution was
attempted. They do not trigger analysis until you explicitly request it. Failed downloads and commands referring to absent files remain
events, with no fabricated report. There is no independent URL fetcher:
transfer support and outbound download behavior come from Cowrie itself.
Archives are retained, not unpacked; raw firmware and scripts are not imported
as native executables. Capture logs and reports currently need manual retention
management. Worker restarts only resume explicitly queued requests; discovery never queues work.

## Verification

Local worker checks:

```
python -m unittest discover -s infra/docker/ghidra -p test_worker.py -v
```

`integration_test.py` runs in a disposable Python container attached to
`honeypot_network`, with Paramiko installed. It serves the container's harmless
`/usr/bin/true` executable, downloads it through Cowrie SSH, attempts execution
inside the emulated shell, attempts a missing URL, explicitly requests Ghidra analysis, waits for it, and checks
the rendered Flask report. It also verifies an SFTP upload through a dynamically created sensor and
removes that test sensor afterward. Run it with the source directory mounted
read-only at `/tests` and `python /tests/integration_test.py`.

The installed Cowrie image blocks private-address downloads. For a local
HTTP test, create a temporary Docker network with subnet `198.18.0.0/24`
(benchmark addresses), connect the original sensor, and attach the test
container to both networks with `198.18.0.10` on the test network. Set
`TEST_HTTP_HOST=198.18.0.10`. Disconnect the sensor and remove the test
network afterward. This avoids altering Cowrie's outbound restrictions.

Local Ghidra jobs do not call OpenAI. AI reports are a separate, explicit
**Generate AI Report** action after Ghidra completes. Listing hashes, viewing
saved reports, and polling job status never generate an AI report.
