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

100 Mordor recordings are split once, with a fixed seed, into **dev (30)**, used only for debugging and prompt work, and **test (70)**, held out for scoring. One dev recording is unavailable upstream. Every system sees the same recordings.

![ATT&CK accuracy by system](eval/results/test-local/chart.png)

| System | What it is | Tactic acc. | Technique top-1 (lenient) | Technique top-3 (lenient) | Avg. time |
|---|---|---:|---:|---:|---:|
| **S** | Majority ATT&CK tag of the Sigma rules that fired (no LLM) | 50% | 35% | 60% | <1 s |
| **C** | Cyber Triage v1's fixed pipeline, ported | 45% | 30% | 30% | 17 s |
| **P** | One LLM prompt over the alerts + an event sample | 45% | 10% | 10% | 28 s |
| **A** | The agent | 25% | 5% | 10% | 67 s |

**Run `test-local`: 20 test recordings, LLM = `qwen2.5:7b` on a laptop via Ollama** (the same model for C, P and A). Full per-recording rows: [eval/results/test-local/](eval/results/test-local/). On all 70 test recordings, S scores 52.9% / 40.0% / 60.0%. Single run per system (repeats = 1), so run-to-run variance is not measured.

**Finding: on a 7B local model, the agent does not beat the simpler systems.** A fixed pipeline or a single prompt only asks the model for one answer. The agent has to plan a 10-step investigation, and a 7B model loses the thread: its tactic accuracy is about half of C's, and 3 of 20 runs ended without a valid verdict. A small dev-split check on a larger model is under Known limitations.

- **Sample size:** n = 20, so each score carries roughly ±20 points of uncertainty (95%). Small gaps between systems are not meaningful; the gap between A and C/P on tactic is the largest.
- **Sigma detection coverage:** 90 of 99 recordings raise at least one alert ([eval/coverage.md](eval/coverage.md)).
- **Lenient** accepts a parent for a sub-technique and vice versa (`T1003` matches `T1003.001`), never a sibling (`T1003.006` does not match `T1003.001`); strict numbers are in `summary.md`.
- **Leakage guard:** Sigma's ATT&CK tags are stripped from everything the agent and the LLM baselines see (only S uses them). Agent memory is emptied before each run and holds only the agent's own verdicts on the dev split.

Reproduce (first `ollama pull qwen2.5:7b` and set `OLLAMA_MODEL=qwen2.5:7b` in `.env`): `uv run triage eval --split test --systems S,C,P,A --subset 20 --model ollama --run-id test-local` (resumable).

## How it works

1. **Data.** [Mordor / OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) recordings of real attacker tools (Empire, Mimikatz, Covenant…) on lab Windows hosts, normalised to flat events. Each recording's ATT&CK labels are the answer key.
2. **Detection.** pySigma matches 2,426 SigmaHQ Windows rules directly against the JSON events. Informational rules are dropped. The rules' ATT&CK tags are removed before anything reaches an LLM.
3. **Agent.** A single LangGraph agent (mode A) with four tools: event search (bounded output), threat-intel lookups (cached, private IPs short-circuit), RAG over 706 ATT&CK techniques + the v1 playbooks (ChromaDB, local ONNX embeddings), and similar past incidents. It has a step cap of 8 (each tool result tells it how many steps are left), and each prompt is compacted to fit free-tier token limits.
4. **Verdict.** The agent ends by calling a `finish` tool whose schema is the `Verdict` model. Invalid output is fed back for up to two retries. If the provider rejects the forced `finish` call (the model reached for another tool), the agent is asked once more, without tools, for the verdict as JSON text.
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
- **Eval model size.** The published run uses a local 7B model, because the Groq free tier allows 200K tokens per model per day. A dev-split check on a larger model (Groq `openai/gpt-oss-120b`, first 5 dev recordings) gave the agent 3/5 on tactic (S: 4/5 on the same 5). Cutting the agent's history to 8K characters and the step cap to 8 dropped tokens per run from about 34K to about 19K at the same 3/5. Five recordings are too few to rank systems, so the test run on the larger model was not done. `qwen/qwen3.8-27b` fails on Groq with 413 (request too large). The memory ablation (A_nomem) was not run.
- **Local only, no auth by design.** The dashboard and API bind to 127.0.0.1 and have no login. Do not expose them to a network as-is.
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
