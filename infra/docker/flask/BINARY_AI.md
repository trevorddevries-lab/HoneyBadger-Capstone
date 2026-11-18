# AI binary reports

After starting the project with `docker compose up -d --build` from
`infra/docker`, open `/binary-analysis`, select an executable's report, and
click **Generate AI Report**. Saved reports load automatically when revisiting
that executable. Merely opening the page does not call OpenAI.

The report includes summary, likely purpose, threat level, confidence,
findings with evidence citations, defensive recommendations, and limitations.
Evidence citations expand to actual exported strings, function names, or
binary metadata. This is an interpretation of the existing static export,
not execution, a malware verdict, or a substitute for code review.

## Data flow

- Flask reads `/app/ghidra-reports/<sha256>.json` from the existing read-only
  Ghidra output mount. Hash selection and the report's embedded hash must match.
- On explicit generation, selected metadata, strings, and function names are
  sent to OpenAI. Raw executable bytes, API keys, and unrelated Cowrie logs are
  not included in the model input. Binary strings themselves can contain
  sensitive data, so review what your honeypot captures before sharing reports.
- Input is limited to 120 strings and 120 function names, with a shared text
  budget. Triage-relevant strings are prioritized and truncation is disclosed.
  Reports over 4 MiB are rejected before loading.
- The Responses API uses a Pydantic structured-output schema. Binary content
  is labeled untrusted evidence in the instructions. Finding references must
  match evidence IDs supplied in the request before the report can be saved.
- Reports render as text in the browser; embedded HTML in binary strings or
  model output is not interpreted as markup.
- Results are saved atomically under `infra/docker/binary-ai-reports/`, which
  is ignored by Git. The original Ghidra report remains unchanged.

`OPENAI_API_KEY` uses the existing Flask environment configuration. The default
model is `gpt-4.1-mini`, matching log analysis; set `BINARY_AI_MODEL` in the
environment file to override it. Requests have a 60-second provider timeout,
no automatic retries, and a 2,500-output-token limit. `store=False` disables
Responses API response storage; this is not a claim about all provider data
retention policies.

The saved report fingerprint includes the complete source report, model, and
prompt version. A changed source/model/prompt invalidates the cached report.
Repeated clicks reuse the cached result; generation is serialized within the
current Flask process. To deliberately regenerate unchanged input, remove
only its saved AI JSON file. Multiple server processes would need a shared
locking mechanism to prevent concurrent duplicate requests.

## Endpoints

- `GET /api/binary/<sha256>/ai-report`: return the current saved report, or
  `{"report": null}` if it has not been generated or its cache is stale.
- `POST /api/binary/<sha256>/ai-report`: generate and persist a report, or
  reuse a current saved one. Provider errors and incomplete/refused responses
  are not cached. Missing source reports return 404.

## Verification

From `infra/docker`, without starting the stopped project services:

```
docker compose run --rm --no-deps flask_app python -m unittest discover -s tests -v
```

Tests mock the provider and cover persistence, cache invalidation, simultaneous
requests, bounded evidence, invalid hashes, unsupported citations, incomplete
responses, missing credentials, read-only GET behavior, and sanitized errors.
A live generation was also verified against the harmless system executable
captured during the pipeline test; its saved report was retrieved successfully.

API implementation reference:
[OpenAI structured outputs](https://developers.openai.com/api/docs/guides/structured-outputs?api-mode=responses).
