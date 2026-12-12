# Cyber Triage v2 (mode A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship Cyber Triage v2 single-agent mode (A): real Mordor attack logs, Sigma detection, a LangGraph triage agent, human approval (dashboard + Telegram via n8n), FastAPI + React, and an eval against baselines. Deployed and documented.

**Architecture:**
- Mordor recordings are normalised to flat JSONL. Sigma rules turn the events into alerts, grouped into one incident per recording.
- A LangGraph tool-calling agent investigates, emits a structured `Verdict`, then pauses on `interrupt()` for approval. State is kept by a SQLite checkpointer.
- FastAPI serves incidents to a React dashboard and notifies n8n, which sends a Telegram message with buttons.
- An eval harness scores A against baselines S, C and single-prompt on a held-out split.

**Tech Stack:** Python 3.12, uv, LangGraph, langchain-core, langchain-groq / langchain-google-genai / langchain-ollama, Pydantic v2, pydantic-settings, FastAPI, sse-starlette, ChromaDB, sentence-transformers, sigma-cli/pySigma (Chainsaw fallback), Langfuse, pytest, React + Vite + TypeScript, n8n, Docker Compose, GitHub Actions, Hugging Face Spaces.

**Spec:** `docs/design.md` (approved 2026-12-12). Mode B (multi-agent) gets its own plan after A ships.

## Global Constraints

- ₹0 budget: free tiers and local models only. No paid API is required for any task.
- Every external call (LLM, VirusTotal, AbuseIPDB, n8n) retries with exponential backoff on 429/5xx, at most 4 attempts.
- Threat-intel lookups are cached on disk. Repeat lookups never hit the API.
- Sigma ATT&CK tags (`attack.*`) never reach the agent or the LLM baselines.
- Agent step cap is 12 tool calls, then a forced `finish`.
- Response actions are simulated only: written to the action log, never executed.
- Secrets live only in `.env`. `.env.example` lists every key with an empty value. CI uses no keys.
- Data, caches and models live under `data/` (gitignored) on `D:`.
- Every commit is made by B Revanth Kumar. Each task ends with the repo runnable.
- Eval split: 30 dev / 70 test (or proportional if fewer recordings), fixed seed `20261212`, stored in `data/split.json` and committed as `eval/split.json`.

## Review Focus

1. **A recording where Sigma fires zero alerts.** The incident is still created, with `alerts=[]` and `detection_miss=True`. The agent triages from a raw-event sample, and nothing crashes. Test in Task 6.
2. **The LLM returns a malformed verdict** (bad JSON, technique `T99999`, tactic not in ATT&CK). The agent retries `finish` up to 2 times, then the incident becomes `failed` with the error stored. The API never returns 500. Tests in Tasks 6 and 8.
3. **A provider is rate-limited or a key is missing** (Groq 429, no VirusTotal key). The LLM falls back to the next provider. `threat_intel` returns `{"status": "unavailable"}` and the agent continues. Tests in Tasks 4 and 5.
4. **A decision is sent twice, or sent for an incident not awaiting approval** (double-tap in Telegram plus a dashboard click). The second call gets 409 and no action executes twice. Test in Task 8.
5. **A huge recording** (100k+ events). `search_events` returns at most 50 rows plus a `total` count, and tool output sent to the LLM is truncated to 4,000 chars. Test in Task 5.

---

## File Structure

```
cyber-triage-v2/
  pyproject.toml  .env.example  .gitignore  Dockerfile  docker-compose.yml  README.md
  .github/workflows/ci.yml
  src/triage/
    config.py            Settings (pydantic-settings)
    schemas.py           all Pydantic models shared across modules
    data/mordor.py       dataset catalogue, download, labels, split
    data/normalize.py    winlogbeat/flat → flat event dict
    detect/sigma.py      Sigma rules → Alerts (tags stripped, kept aside for baseline S)
    llm.py               provider chain + retries + Langfuse callback
    tools/events.py      search_events
    tools/intel.py       threat_intel + disk cache
    tools/playbooks.py   RAG index build + search_playbooks
    tools/memory.py      similar_incidents + store_incident
    agent/state.py       TriageState
    agent/prompts/       system.md, finish.md
    agent/graph.py       build_graph(), run_triage()
    agent/respond.py     approve node (interrupt) + execute_actions
    api/store.py         SQLite incident store
    api/notify.py        n8n webhook client
    api/main.py          FastAPI app
    cli.py               `triage` CLI (typer)
    eval/baselines.py    S, C, single-prompt
    eval/metrics.py      scoring
    eval/run.py          eval runner → eval/results/*.jsonl + summary.md + chart.png
  web/                   React + Vite + TS dashboard
  n8n/approval-workflow.json
  tests/  fakes.py, fixtures/, test_*.py
  docs/design.md  docs/superpowers/plans/
```

---

### Task 1: Scaffold, config, schemas, CI

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `.env.example`, `src/triage/__init__.py`, `src/triage/config.py`, `src/triage/schemas.py`, `.github/workflows/ci.yml`
- Test: `tests/test_schemas.py`

**Interfaces:**
- Produces (in `schemas.py`):
  - `Event = dict[str, Any]` (flat; always has `EventID: int`, `Channel: str`, `Computer: str`, `ts: str`, `ref: str`)
  - `DatasetLabel(dataset_id: str, title: str, techniques: list[str], tactics: list[str])`
  - `Alert(rule_id: str, title: str, level: str, host: str, event_refs: list[str])`. It has no tag field.
  - `Incident(id: str, dataset_id: str, alerts: list[Alert], detection_miss: bool, status: Literal["running","awaiting_approval","closed","failed"], verdict: Verdict | None, error: str | None)`
  - `TechniqueGuess(technique_id: str, confidence: float)`. `technique_id` matches `^T\d{4}(\.\d{3})?$`; confidence is in [0,1].
  - `ProposedAction(kind: Literal["isolate_host","disable_account","kill_process","block_ip","block_hash"], target: str, reason: str)`
  - `Verdict(tactic_id: str, techniques: list[TechniqueGuess], severity: Literal["critical","high","medium","low"], summary: str, evidence: list[str], actions: list[ProposedAction])`. `tactic_id` matches `^TA\d{4}$`; `techniques` has 1–3 items, sorted by confidence descending.
  - `Decision(approved: bool, reason: str = "", channel: Literal["dashboard","telegram"])`
- Produces (in `config.py`): `Settings` with `groq_api_key`, `gemini_api_key`, `ollama_model`, `llm_chain: list[str]` (default `["groq","gemini","ollama"]`), `virustotal_api_key`, `abuseipdb_api_key`, `langfuse_public_key`, `langfuse_secret_key`, `langfuse_host`, `n8n_webhook_url`, `data_dir: Path` (default `./data`), `agent_mode: Literal["single","multi"]` (default `single`), `step_cap: int = 12`. Also `get_settings()` (cached).

- [ ] **Step 1:** Install uv (`winget install astral-sh.uv`), then run `uv init --package --name triage` and add the deps from the Tech Stack line plus `pytest`, `ruff` and `typer` as dev/CLI deps.
- [ ] **Step 2: Write failing tests** `tests/test_schemas.py`:
  - `test_verdict_rejects_bad_technique`: `TechniqueGuess(technique_id="T99999", confidence=0.5)` raises `ValidationError`.
  - `test_verdict_rejects_bad_tactic`: `Verdict(tactic_id="TA12", ...)` raises.
  - `test_verdict_sorts_techniques`: given confidences `[0.2, 0.9]`, `v.techniques[0].confidence == 0.9`.
  - `test_verdict_caps_techniques`: 4 techniques raises.
  - `test_alert_has_no_tags_field`: `"tags" not in Alert.model_fields`.
- [ ] **Step 3:** Run `uv run pytest tests/test_schemas.py -v`. Expected: FAIL (import error).
- [ ] **Step 4:** Implement `schemas.py` and `config.py` as above.
- [ ] **Step 5:** Run `uv run pytest -v`. Expected: 5 passed.
- [ ] **Step 6:** Add `.gitignore` (`data/`, `.env`, `.venv/`, `web/node_modules/`, `web/dist/`), `.env.example` with every Settings key empty, and `ci.yml` running `uv sync` + `uv run ruff check` + `uv run pytest` on push/PR (Python 3.12, ubuntu-latest, no secrets).
- [ ] **Step 7:** Commit: `chore: scaffold project, settings, shared schemas, CI`.

### Task 2: Mordor catalogue, normaliser, labels, split

**Files:**
- Create: `src/triage/data/normalize.py`, `src/triage/data/mordor.py`
- Test: `tests/test_normalize.py`, `tests/test_mordor.py`, `tests/fixtures/winlogbeat_sample.jsonl` (5 real lines cut from `empire_wdigest_downgrade`), `tests/fixtures/flat_sample.jsonl` (3 lines in the newer flat layout), `tests/fixtures/SDWIN-190518201922.yaml`

**Interfaces:**
- Consumes: `Event`, `DatasetLabel`, `Settings.data_dir`
- Produces:
  - `normalize_event(raw: dict, ref: str) -> Event`
  - `list_datasets() -> list[DatasetLabel]`: reads every `datasets/atomic/_metadata/SDWIN-*.yaml` with `platform: Windows` and a `Host` file. Cached at `data/catalogue.json`.
  - `load_events(dataset_id: str) -> list[Event]`: downloads the `Host` `.tar.gz`/`.zip` into `data/raw/`, normalises it, and caches it as `data/events/{id}.jsonl`.
  - `get_split() -> dict[Literal["dev","test"], list[str]]`

- [ ] **Step 1: Write failing tests:**
  - `test_normalize_winlogbeat`: the first fixture Sysmon line, after normalising, has `EventID == 10`, `Channel == "Microsoft-Windows-Sysmon/Operational"`, `Computer` set, the `SourceImage` key at top level, and `ref == "<dataset>:<record_number>"`.
  - `test_normalize_flat_passthrough`: a flat fixture line keeps its `EventID`/`Channel` and gets `ref` and `ts`.
  - `test_label_parsing`: the fixture yaml produces `techniques == ["T1112"]` and `tactics == ["TA0005"]`.
  - `test_split_is_deterministic_and_disjoint`: with 100 fake ids, two calls give equal results; dev ∩ test = ∅; `len(dev) == 30`.
- [ ] **Step 2:** Run `uv run pytest tests/test_normalize.py tests/test_mordor.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement.
  - Winlogbeat layout: lift `event_data.*` to top level, `event_id`→`EventID`, `log_name`→`Channel`, `computer_name`→`Computer`, `@timestamp`→`ts`, `record_number`→ref suffix. The Sysmon channel name must match what Sigma's `windows` logsource expects.
  - Fetch metadata through the GitHub tree API plus raw URLs. Open archives with Python `tarfile`/`zipfile` (the system `gzip` fails on these files).
  - Split: shuffle the sorted ids with `random.Random(20261212)`. The first 30% go to dev.
- [ ] **Step 4:** Run the tests. Expected: 4 passed.
- [ ] **Step 5:** Smoke test: `uv run triage datasets list` prints the count and the first 5 ids, and `uv run triage datasets fetch SDWIN-190518201922` reports 2710 events. Add both CLI commands in `cli.py`.
- [ ] **Step 6:** Commit: `feat(data): Mordor catalogue, normaliser, ATT&CK labels, fixed split`.

### Task 3: Sigma detection + coverage

**Files:**
- Create: `src/triage/detect/sigma.py`, `scripts/coverage.py`
- Test: `tests/test_sigma.py`

**Interfaces:**
- Consumes: `load_events`, `Alert`
- Produces:
  - `detect(events: list[Event]) -> tuple[list[Alert], list[list[str]]]`: alerts, plus a parallel list of each alert's stripped `attack.t*` tags, which only baseline S may read.
  - `build_incident(dataset_id: str) -> tuple[Incident, list[list[str]]]`

- [ ] **Step 1 (spike, 1h max):** Clone `SigmaHQ/sigma` into `data/sigma`. Run `sigma match --help`, then match `rules/windows` against `data/events/SDWIN-190518201922.jsonl`.
  - If it returns hits with rule ids, use the pySigma matching API (or the CLI via `subprocess`, with JSON output).
  - Otherwise install Chainsaw and use `chainsaw hunt --sigma ... --mapping mappings/sigma-event-logs-all.yml --json`.
  - Record the choice and reason in `docs/decisions.md`.
- [ ] **Step 2: Write failing tests** (using a tiny hand-written Sigma rule in `tests/fixtures/rules/` that matches `EventID: 10` with `GrantedAccess: '0x1010'`):
  - `test_detect_fires_on_fixture`: the winlogbeat fixture produces ≥1 alert with `rule_id` equal to the fixture rule's id and non-empty `event_refs`.
  - `test_tags_stripped`: `"attack" not in alert.model_dump_json()`; the parallel tag list contains `"attack.t1003.001"`.
  - `test_no_alerts_sets_detection_miss`: events matching nothing give `incident.detection_miss is True` and `alerts == []`.
- [ ] **Step 3:** Run `uv run pytest tests/test_sigma.py -v`. Expected: FAIL.
- [ ] **Step 4:** Implement `detect` and `build_incident`. Merge alerts with the same `rule_id` on the same host into one alert carrying all refs.
- [ ] **Step 5:** Run the tests. Expected: 3 passed.
- [ ] **Step 6:** Run `uv run python scripts/coverage.py`. It writes `eval/coverage.md` with "Sigma caught N/M recordings" and a per-tactic table. Commit that file.
- [ ] **Step 7:** Commit: `feat(detect): Sigma detection with tag stripping and coverage report`.

### Task 4: LLM provider chain + tracing

**Files:**
- Create: `src/triage/llm.py`, `tests/fakes.py`
- Test: `tests/test_llm.py`

**Interfaces:**
- Produces:
  - `get_chat_model() -> BaseChatModel`: Groq → Gemini → Ollama, following `Settings.llm_chain`, via `.with_fallbacks(...)`. Providers without a key are skipped. Each provider retries on 429/5xx (max 4, exponential).
  - `tracing_callbacks() -> list`: a Langfuse `CallbackHandler` when keys are set, else `[]`.
  - `tests/fakes.py: ScriptedChatModel(responses: list[AIMessage])`: returns the responses in order. `bind_tools` returns self, and it records the received messages in `.calls`.

- [ ] **Step 1: Write failing tests:**
  - `test_chain_skips_providers_without_keys`: with only `ollama_model` set, the chain has 1 model.
  - `test_falls_back_on_rate_limit`: the first fake raises a 429-style error and the second returns "ok"; the result is "ok".
  - `test_no_langfuse_without_keys`: `tracing_callbacks() == []`.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement. Model names come from Settings with defaults; pick current free-tier tool-calling models at build time and note them in `docs/decisions.md`.
- [ ] **Step 4:** Run the tests. Expected: 3 passed.
- [ ] **Step 5:** Commit: `feat(llm): provider fallback chain with retries and Langfuse tracing`.

### Task 5: Agent tools

**Files:**
- Create: `src/triage/tools/events.py`, `tools/intel.py`, `tools/playbooks.py`, `tools/memory.py`, `scripts/build_index.py`
- Test: `tests/test_tools.py`

**Interfaces:**
- Consumes: `Event`, `Incident`, `Verdict`, `Settings`
- Produces (all LangChain `@tool`s bound to an incident's events via a factory):
  - `make_tools(events: list[Event], memory: IncidentMemory) -> list[BaseTool]`, which returns:
  - `search_events(filters: dict[str,str], group_by: str | None = None, limit: int = 50) -> str`: JSON with `total`, `rows` (≤50) or `groups` (top 20 counts). Output is truncated to 4,000 chars.
  - `threat_intel(indicator: str, kind: Literal["ip","hash","domain"]) -> str`: cache at `data/cache/intel.sqlite`. Private/RFC1918 IPs return `{"status":"internal"}` without an API call. A missing key returns `{"status":"unavailable"}`.
  - `search_playbooks(query: str, k: int = 4) -> str`: ChromaDB collection `playbooks` at `data/chroma`.
  - `similar_incidents(query: str, k: int = 3) -> str`
  - `IncidentMemory(path: Path)` with `.add(incident_id: str, summary: str, verdict: Verdict)`, `.search(query: str, k: int) -> list[dict]`, `.clear()`
- `scripts/build_index.py`: indexes ATT&CK Enterprise techniques (from `mitre/cti` `enterprise-attack.json`: name, ID, tactic, description, detection) plus the v1 playbook text (copied into `data/playbooks/v1_playbooks.txt`, credited).

- [ ] **Step 1: Write failing tests:**
  - `test_search_events_caps_rows`: 100,000 synthetic events give `len(rows) == 50` and `total == 100000`, with output length ≤ 4000.
  - `test_search_events_group_by`: `group_by="Image"` returns counts sorted descending.
  - `test_intel_private_ip_skips_api` (the HTTP client is mocked and asserted not called).
  - `test_intel_missing_key_unavailable`.
  - `test_intel_cache_hit`: the second identical call makes 0 HTTP calls.
  - `test_intel_retries_429_then_succeeds`.
  - `test_memory_roundtrip_and_clear`.
  - `test_playbook_search_returns_technique` (a tiny index built in tmp from 3 fixture techniques; the query "registry modification wdigest" returns T1112 first).
- [ ] **Step 2:** Run `uv run pytest tests/test_tools.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement. The embedding model is a small sentence-transformers model, loaded from `HF_HOME`.
- [ ] **Step 4:** Run the tests. Expected: 8 passed.
- [ ] **Step 5:** Run `uv run python scripts/build_index.py`. It prints the number of indexed docs (>600).
- [ ] **Step 6:** Commit: `feat(tools): event search, cached threat intel, ATT&CK playbook RAG, incident memory`.

### Task 6: Triage agent graph (mode A) + Langfuse + CLI

**Files:**
- Create: `src/triage/agent/state.py`, `agent/graph.py`, `agent/prompts/system.md`, `agent/prompts/finish.md`
- Modify: `src/triage/cli.py` (add `triage run <dataset_id>`)
- Test: `tests/test_graph.py`

**Interfaces:**
- Consumes: `make_tools`, `get_chat_model`, `tracing_callbacks`, `build_incident`, `Verdict`
- Produces:
  - `TriageState(TypedDict)`: `incident: Incident`, `messages: Annotated[list, add_messages]`, `steps: int`, `verdict: Verdict | None`, `finish_attempts: int`, `decision: Decision | None`
  - `build_graph(model: BaseChatModel, tools: list[BaseTool], checkpointer) -> CompiledGraph`, with nodes `agent → tools → agent …`, `finish`, `approve` (Task 7), `execute` (Task 7)
  - `run_triage(dataset_id: str, thread_id: str) -> Incident`: runs until the verdict or the interrupt

- [ ] **Step 1: Write failing tests** (all with `ScriptedChatModel`):
  - `test_agent_calls_tool_then_finishes`: script = [tool_call search_events, finish call with a valid verdict]. Result: `verdict.tactic_id == "TA0005"`, `steps == 1`.
  - `test_step_cap_forces_finish`: the script issues 20 tool calls. The graph routes to `finish` after 12, so `steps == 12` and a verdict exists.
  - `test_malformed_finish_retries_then_fails`: 3 invalid finish payloads give `incident.status == "failed"` and an `error` containing "verdict".
  - `test_detection_miss_uses_raw_sample`: with `alerts=[]`, the first system/user message contains "no Sigma alerts" and ≤200 sampled events.
  - `test_prompt_has_no_attack_tags`: no message sent to the model contains `"attack.t"`.
- [ ] **Step 2:** Run `uv run pytest tests/test_graph.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement.
  - `finish` binds the model to the `Verdict` schema via `with_structured_output(Verdict)`. A `ValidationError` increments `finish_attempts`, and the third failure marks the incident failed.
  - The system prompt gives the alerts as `rule title + level + host + counts`, and tells the agent to cite event `ref`s as evidence.
  - Attach `tracing_callbacks()` via the run config.
- [ ] **Step 4:** Run the tests. Expected: 5 passed.
- [ ] **Step 5:** Smoke test: `uv run triage run SDWIN-190518201922` (Groq key set) prints the verdict JSON and the steps; the Langfuse UI shows the trace.
- [ ] **Step 6:** Commit: `feat(agent): LangGraph single-agent triage with structured verdict and step cap`.

### Task 7: Approval interrupt, checkpointer, action log

**Files:**
- Create: `src/triage/agent/respond.py`
- Modify: `src/triage/agent/graph.py` (wire `finish → approve → execute → END`)
- Test: `tests/test_respond.py`

**Interfaces:**
- Produces:
  - The `approve` node calls `interrupt({"incident_id", "verdict"})`. Resuming uses `Command(resume=Decision)`.
  - `execute_actions(incident: Incident, decision: Decision) -> list[dict]`: appends one JSON line per action to `data/actions.jsonl` with `{"incident_id","kind","target","approved","channel","ts"}`. Rejected actions are logged with `approved: false`.
  - `resume_triage(thread_id: str, decision: Decision) -> Incident`
  - Checkpointer: `SqliteSaver` at `data/checkpoints.sqlite`.
- After `execute`, the incident summary and verdict are written to `IncidentMemory`.

- [ ] **Step 1: Write failing tests:**
  - `test_pauses_for_approval`: after `run_triage`, `status == "awaiting_approval"` and `data/actions.jsonl` is empty.
  - `test_resume_after_restart`: build a new graph instance on the same sqlite file, resume with approval; status is `"closed"` and the actions are logged once.
  - `test_reject_logs_not_executed`.
  - `test_memory_written_after_close`.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the tests. Expected: 4 passed.
- [ ] **Step 5:** Commit: `feat(agent): human approval via LangGraph interrupt with durable checkpoints`.

### Task 8: FastAPI + incident store + SSE

**Files:**
- Create: `src/triage/api/store.py`, `api/notify.py`, `api/main.py`
- Test: `tests/test_api.py`

**Interfaces:**
- Consumes: `run_triage`, `resume_triage`, `list_datasets`
- Produces (endpoints exactly as in spec §6.4):
  - `POST /incidents {dataset_id}` → 202 `{id}`. Triage runs as a background task.
  - `GET /incidents`
  - `GET /incidents/{id}` → `Incident` + `steps: list[{tool, args, summary}]`
  - `POST /incidents/{id}/decision {approved, reason, channel}` → 200 `Incident`. 409 if the status is not `awaiting_approval`. 404 if unknown.
  - `GET /incidents/{id}/stream`: SSE events `step`, `verdict`, `awaiting_approval`, `closed`, `failed`
  - `GET /datasets` (the catalogue, for the UI dropdown)
  - `GET /health` → `{"status":"ok"}`
  - `notify_awaiting(incident: Incident) -> None`: POSTs to `Settings.n8n_webhook_url` when set. Failures are logged and never break triage.
  - `IncidentStore(path)` (SQLite at `data/incidents.sqlite`): `.create`, `.get`, `.list`, `.update_status` with compare-and-set: `update_status(id, from_status, to_status) -> bool`

- [ ] **Step 1: Write failing tests** (TestClient, with `run_triage` patched to the scripted graph):
  - `test_health`
  - `test_create_then_awaiting_approval`
  - `test_decision_twice_returns_409_and_actions_once`
  - `test_decision_unknown_404`
  - `test_failed_triage_not_500`: a `GET` on a failed incident returns 200 with `status == "failed"`.
  - `test_notify_called_on_awaiting` (the webhook is mocked)
  - `test_notify_failure_does_not_break` (the webhook raises; the incident is still `awaiting_approval`)
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement. Compare-and-set on `awaiting_approval → closing` guards the double decision. Add CORS for the Vite dev origin.
- [ ] **Step 4:** Run the tests. Expected: 7 passed.
- [ ] **Step 5:** Commit: `feat(api): FastAPI incidents API with SSE, idempotent decisions, n8n notify`.

### Task 9: React dashboard

**Files:**
- Create: `web/` (Vite React TS): `src/api.ts`, `src/pages/Incidents.tsx`, `src/pages/Incident.tsx`, `src/pages/Eval.tsx`, `src/components/Timeline.tsx`, `src/components/VerdictCard.tsx`, `src/components/ApprovalBar.tsx`
- Test: `web/src/__tests__/ApprovalBar.test.tsx` (Vitest + Testing Library)

**Interfaces:**
- Consumes: the Task 8 endpoints. `api.ts` exports typed `listIncidents`, `getIncident`, `createIncident`, `decide`, `streamIncident(id, onEvent)`, `listDatasets`.
- Pages:
  - Incidents: list + "Triage a recording" dropdown.
  - Incident: live timeline from SSE, verdict card (tactic, top 3 techniques with confidence bars, severity, evidence refs, summary), and an approval bar with each proposed action plus Approve/Reject.
  - Eval: renders `eval/results/summary.json` (cut item 3).

- [ ] **Step 1: Write failing tests:**
  - `ApprovalBar` shows its buttons only when `status === "awaiting_approval"`.
  - Clicking Approve calls `decide(id, {approved: true, channel: "dashboard"})` once, and the buttons are disabled while pending.
  - A 409 response shows "Already decided".
- [ ] **Step 2:** Run `cd web && npm test`. Expected: FAIL.
- [ ] **Step 3:** Implement. Build output goes to `web/dist`, which FastAPI serves as static files at `/` in production.
- [ ] **Step 4:** Run `npm test`. Expected: 3 passed. Run `npm run build`. Expected: success.
- [ ] **Step 5:** Manual check: run `uv run uvicorn triage.api.main:app` and `npm run dev`, triage the WDigest recording, watch the timeline, approve, and see the status go to closed.
- [ ] **Step 6:** Add a `web` job to CI (`npm ci && npm test && npm run build`).
- [ ] **Step 7:** Commit: `feat(web): React dashboard with live agent timeline and approval`.

### Task 10: n8n + Telegram (compose profile `telegram`)

**Files:**
- Create: `n8n/approval-workflow.json`, `docs/telegram-setup.md`
- Modify: `docker-compose.yml` (services `n8n` and `tunnel` under profile `telegram`)

**Interfaces:**
- Consumes: the webhook payload from `notify_awaiting` (`{incident_id, dataset_id, tactic_id, techniques, severity, summary, actions}`) and `POST /incidents/{id}/decision`.
- Workflow:
  1. Webhook trigger.
  2. Telegram "send message", with inline keyboard buttons `approve:{id}` and `reject:{id}`.
  3. A Telegram Trigger (callback_query) node.
  4. An HTTP Request to `http://api:8000/incidents/{id}/decision` with `channel: "telegram"`.
  5. Answer the callback. On 409, edit the message to "Already decided".
- The `tunnel` service runs `cloudflare/cloudflared tunnel --url http://n8n:5678` and gives n8n its public `WEBHOOK_URL`.

- [ ] **Step 1:** Create a bot via BotFather. Put the token and chat id in `.env` (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) and the keys in `.env.example`.
- [ ] **Step 2:** Build the workflow in the n8n UI, then export it to `n8n/approval-workflow.json`, with credentials stripped.
- [ ] **Step 3: Manual verification:** run `docker compose --profile telegram up`, then trigger a triage. The phone receives the message within 10 s. Tapping Approve closes the incident in the dashboard. Tapping again shows "Already decided".
- [ ] **Step 4:** Write `docs/telegram-setup.md` (bot, env, profile, tunnel URL step).
- [ ] **Step 5:** Commit: `feat(n8n): Telegram approval workflow via n8n (optional compose profile)`.

### Task 11: Baselines S, C, single-prompt

**Files:**
- Create: `src/triage/eval/baselines.py`
- Test: `tests/test_baselines.py`

**Interfaces:**
- Consumes: `build_incident` (alerts + hidden tags), `get_chat_model`, `make_tools`
- Produces (each returns a `Verdict | None`):
  - `baseline_sigma_tags(hidden_tags: list[list[str]]) -> Verdict | None`: majority technique tag across the fired rules, mapped to its tactic using the ATT&CK STIX tactic for that technique. Returns None if no tags.
  - `baseline_fixed_pipeline(incident, events, model) -> Verdict`: v1's fixed order ported. It calls threat intel on every IP, then log summary, then playbook search on the alert titles, then one synthesis call into `Verdict`, with no tool choice.
  - `baseline_single_prompt(incident, events, model) -> Verdict`: one structured-output call with alerts + a 200-event sample.

- [ ] **Step 1: Write failing tests:**
  - `test_sigma_tags_majority` (tags `[[t1112],[t1112],[t1003.001]]` give `T1112` first and tactic `TA0005`).
  - `test_sigma_tags_none_returns_none`.
  - `test_fixed_pipeline_calls_in_order` (spy on the tools).
  - `test_single_prompt_one_call` (the scripted model gets exactly 1 call).
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the tests. Expected: 4 passed.
- [ ] **Step 5:** Commit: `feat(eval): baselines S (Sigma tags), C (v1 fixed pipeline), single-prompt`.

### Task 12: Eval harness, metrics, results

**Files:**
- Create: `src/triage/eval/metrics.py`, `src/triage/eval/run.py`
- Modify: `cli.py` (`triage eval --split test --systems S,C,P,A,A_nomem --repeats 1 --model ollama`)
- Test: `tests/test_metrics.py`

**Interfaces:**
- System codes: `S` = `baseline_sigma_tags`, `C` = `baseline_fixed_pipeline`, `P` = `baseline_single_prompt`, `A` = `run_triage` with the approval auto-skipped in eval, `A_nomem` = A with empty memory.
- Produces:
  - `score(pred: Verdict | None, label: DatasetLabel) -> dict`. Keys: `tactic_ok` (pred tactic ∈ label tactics), `tech_top1_strict`, `tech_top3_strict` (exact id), `tech_top1_lenient`, `tech_top3_lenient` (parent ids `T1003` ≡ `T1003.001`). None scores all False.
  - `run_eval(split, systems, repeats, subset: int | None) -> Path`: writes `eval/results/{run_id}/results.jsonl` (one row per system × recording × repeat, with scores, tool_calls, tokens in/out, latency_s, model, error), plus `summary.md`, `summary.json` and `chart.png` (a grouped bar chart of tactic acc / top-3 lenient per system).
  - Memory protocol: clear memory, then run A over the dev split (populating memory with A's own verdicts), then evaluate on test. `A_nomem` runs with an empty memory.
  - Resumable: rows already in results.jsonl are skipped on restart (needed for overnight runs and rate limits).

- [ ] **Step 1: Write failing tests:**
  - `test_score_tactic_any_label`
  - `test_score_lenient_parent_match` (pred `T1003`, label `T1003.001`: lenient top-1 true, strict false)
  - `test_score_top3`
  - `test_score_none_all_false`
  - `test_run_eval_resumes` (a fake system; the second invocation adds 0 rows)
  - `test_test_split_never_in_memory` (after the protocol, memory ids ⊆ dev ids)
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement. Follow the dataviz skill for the chart.
- [ ] **Step 4:** Run the tests. Expected: 6 passed.
- [ ] **Step 5:** Tune prompts on **dev only**: run `triage eval --split dev --systems A`, iterate, then freeze the prompts. Commit: `chore(agent): freeze prompts after dev tuning`.
- [ ] **Step 6:** Overnight: `ollama pull <model>`, then `uv run triage eval --split test --systems S,C,P,A,A_nomem --model ollama`. Then (cut item 1) `--subset 20 --repeats 3 --systems A`.
- [ ] **Step 7:** Commit `eval/results/<run_id>/` (summary + chart + jsonl): `feat(eval): test-split results for S, C, P, A`.

### Task 13: Docker Compose, Hugging Face Spaces, README

**Files:**
- Create: `Dockerfile` (multi-stage: node builds `web/dist`, python serves the API + static), `docker-compose.yml` (`api` + volume `./data`; `n8n` + `tunnel` under profile `telegram`), `README.md`, `docs/architecture.png` (or a Mermaid diagram in the README), `space/README.md` (HF Spaces header)
- Modify: `api/main.py` (`DEMO_MODE`: preload 5 recorded incidents from `demo/`, rate-limit `POST /incidents` to 1/min per IP)

- [ ] **Step 1:** Fresh clone test: `git clone` into a temp dir, `cp .env.example .env`, add only `GROQ_API_KEY`, run `docker compose up`, open `http://localhost:8000`, triage one recording and approve it. Expected: works end to end.
- [ ] **Step 2:** Record 5 demo incidents into `demo/` using `triage run --save`.
- [ ] **Step 3:** Create an HF Space (Docker SDK, free CPU), set `GROQ_API_KEY` and `DEMO_MODE=1` as secrets, and push. Expected: the public URL loads, the demo incidents are visible, and a live triage works.
- [ ] **Step 4:** Write the README in this order:
  1. One-line pitch
  2. Demo GIF and live link
  3. Architecture diagram
  4. Results table from `summary.md`, plus the chart and coverage line, stating which model produced the numbers
  5. How it works
  6. Design decisions (**Revanth writes this section himself**; the plan provides headings only: why Mordor, why Sigma first, why tags stripped, why single agent first, why interrupt + checkpointer)
  7. Known limitations (lab IPs give threat intel little signal; Sigma coverage; 7–8B model)
  8. Setup
  9. Credits (v1 team, OTRF, SigmaHQ, MITRE)
- [ ] **Step 5:** CI green on GitHub. Push to `github.com/BRK15/cyber-triage-v2` (the repo is created by Revanth; pushing needs his go-ahead).
- [ ] **Step 6:** Commit: `docs: README, results, deployment`. **A ships.**

---

## After A ships
- Demo video (60–90 s, including the Telegram approval). Record it with OBS.
- Write the mode B plan (supervisor + specialists, `AGENT_MODE=multi`, 2-day limit).
- Rewrite the resume bullet to match exactly what shipped.
