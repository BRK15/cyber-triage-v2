# Cyber Triage v2

**An AI security analyst that triages real attack logs, measured against ground truth, with a human approving every response.**

Raw Windows and Sysmon logs from real (lab) attacks go in. Sigma rules raise alerts, a LangGraph agent investigates with tools, and out comes a verdict: the MITRE ATT&CK tactic and techniques, severity, the evidence chain, and proposed response actions. Nothing executes until a human approves it.

<!-- TODO(Revanth): demo GIF + live Hugging Face link -->
> Live demo: _coming soon_ · Demo video: _coming soon_

## Architecture

```mermaid
flowchart LR
    M[(Mordor attack<br/>recordings)] --> N[Normalise<br/>events]
    N --> S[Sigma detection<br/>2,426 SigmaHQ rules]
    S -- alerts, ATT&CK tags stripped --> A
    subgraph A[LangGraph agent]
        direction TB
        L[LLM<br/>Groq / Gemini / Ollama] <--> T[Tools]
        T --- T1[search_events]
        T --- T2[threat_intel]
        T --- T3[search_playbooks<br/>ATT&CK RAG]
        T --- T4[similar_incidents<br/>memory]
    end
    A --> V[Structured verdict<br/>tactic · techniques · severity · evidence · actions]
    V --> H{Human approval<br/>interrupt + checkpoint}
    H -- approve --> X[Simulated response<br/>+ action log]
    H -- reject --> R[Closed, no action]
    API[FastAPI + SSE] -.-> UI[React dashboard]
    A -.live steps.-> API
```

## Results

<!-- Filled from eval/results/<run_id>/summary.md once the test-split run finishes. -->
Evaluated on a **held-out test split of 70 Mordor recordings** (30 more are the dev split used for prompt tuning). Every system sees the same recordings.

| System | What it is | Tactic acc. | Technique top-1 (lenient) | Technique top-3 (lenient) |
|---|---|---:|---:|---:|
| **S** | Majority ATT&CK tag of the Sigma rules that fired (no LLM) | 52.9% | 42.9% | 64.3% |
| **C** | Cyber Triage v1's fixed pipeline, ported | _pending_ | _pending_ | _pending_ |
| **P** | One LLM prompt over the alerts + an event sample | _pending_ | _pending_ | _pending_ |
| **A** | The agent | _pending_ | _pending_ | _pending_ |
| **A_nomem** | The agent with memory off | _pending_ | _pending_ | _pending_ |

- **Sigma detection coverage:** 90 of 99 recordings raise at least one alert ([eval/coverage.md](eval/coverage.md)).
- **Lenient** counts a parent technique for a sub-technique label (`T1003` matches `T1003.001`); strict numbers are in `summary.md`.
- **Model:** _pending_ (the README will state exactly which model produced which number).
- **Leakage guard:** Sigma's ATT&CK tags are stripped from everything the agent and the LLM baselines see (only S uses them). Agent memory is emptied before each run and holds only the agent's own verdicts on the dev split.

Reproduce: `uv run triage eval --split test --systems S,C,P,A,A_nomem --model ollama` (resumable).

## How it works

1. **Data.** [Mordor / OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) recordings of real attacker tools (Empire, Mimikatz, Covenant…) on lab Windows hosts, normalised to flat events. Each recording's ATT&CK labels are the answer key.
2. **Detection.** pySigma matches 2,426 SigmaHQ Windows rules directly against the JSON events. Informational rules are dropped. The rules' ATT&CK tags are removed before anything reaches an LLM.
3. **Agent.** A single LangGraph agent (mode A) with four tools: event search (bounded output), threat-intel lookups (cached, private IPs short-circuit), RAG over 706 ATT&CK techniques + the v1 playbooks (ChromaDB, local ONNX embeddings), and similar past incidents. It has a step cap of 12, and each prompt is compacted to fit free-tier token limits.
4. **Verdict.** The agent ends by calling a `finish` tool whose schema is the `Verdict` model. Invalid output is fed back for up to two retries.
5. **Human in the loop.** The graph interrupts before any action, with a durable SQLite checkpoint. Approve or reject from the dashboard; a compare-and-set prevents double decisions. Actions are simulated and logged.
6. **API + UI.** FastAPI streams each agent step over server-sent events to a React dashboard (live timeline, pipeline tracker, verdict, approval).

## Design decisions

<!-- Revanth writes this section. Headings from the plan: -->
### Why Mordor
### Why Sigma first
### Why the ATT&CK tags are stripped
### Why a single agent first
### Why an interrupt + checkpointer for approval

## Known limitations

- **Lab IPs give threat intel little signal.** Most Mordor traffic is private lab addresses, so reputation lookups rarely help.
- **Sigma coverage is 90/99.** On a detection miss, the agent triages from a raw event sample.
- **Eval model size.** The full eval runs on a local 7–8B model (free); the hosted demo uses a larger Groq model.
- **Actions are simulated.** Nothing touches a real host.
- **Severity has no ground truth** in Mordor, so it is shown, not scored.

## Setup

**Docker (recommended):**

```bash
cp .env.example .env        # add GROQ_API_KEY (free at console.groq.com)
docker compose up           # first start fetches Sigma rules + builds the ATT&CK index
# open http://localhost:8000
```

**Local development:**

```bash
uv sync && uv run triage setup
uv run uvicorn triage.api.main:app --port 8000
cd web && npm ci && npm run dev      # dashboard on http://localhost:5173
uv run pytest -q                      # tests use fake LLMs: no keys needed
```

CLI: `uv run triage run <dataset_id>` triages one recording; `uv run triage eval --help` runs the benchmark.

## Credits

- **Cyber Triage v1** team ([bhadrakorukonda/Cyber-Triage](https://github.com/bhadrakorukonda/Cyber-Triage), [Hardhik-Poosa/Cyber_Triage](https://github.com/Hardhik-Poosa/Cyber_Triage)): the original project. Its playbooks are in the RAG index, and its fixed pipeline is baseline C.
- [OTRF Security-Datasets (Mordor)](https://github.com/OTRF/Security-Datasets): attack recordings and labels.
- [SigmaHQ](https://github.com/SigmaHQ/sigma): detection rules.
- [MITRE ATT&CK](https://attack.mitre.org/): technique and tactic data.
