# Cyber Triage v2: Design

Status: draft for approval · Owner: B Revanth Kumar (GitHub BRK15) · Date: 2026-12-12

## 1. Intent and why

Cyber Triage v1 was a team project (repos: `bhadrakorukonda/Cyber-Triage`, `Hardhik-Poosa/Cyber_Triage`). It is a fixed 6-step Python pipeline over 5 mock alerts, with no LangGraph, no API, no human approval, no tests and no evals.

v2 is a rebuild by Revanth, in his own repository, crediting the original team in the README. It exists to put a flagship AI-engineering project on his GitHub that:

1. **Backs every claim on his resume with code.** A reviewer who searches the repo for "LangGraph", "FastAPI", "n8n" or "approval" finds them doing real work.
2. **Shows depth.** It runs on real attack data, is measured against ground truth and baselines, is traced, tested and deployed.

The audience is recruiters, hiring engineers and founders, who spend about 30 seconds on the repo and then perhaps 30 minutes in an interview asking about it. Revanth must be able to explain every design choice.

## 2. What it does

A security analyst's assistant. Raw Windows and Sysmon logs from a real (lab) attack go in. Out comes a triaged incident: what happened, which MITRE ATT&CK tactic and technique, how severe, the evidence chain, and proposed response actions. A human approves or rejects the actions from a dashboard or from Telegram.

```
Mordor recording (raw JSON events)
   │
   ▼
Detect: Sigma rules → alerts
   │   (alerts grouped into one incident per recording)
   ▼
Triage agent (LangGraph)
   │   picks tools in a loop: log search · threat intel · playbook RAG · past incidents
   ▼
Verdict: tactic, technique (top 3), severity, evidence, summary
   │
   ▼
Propose actions ──► PAUSE (LangGraph interrupt) ──► human approves/rejects
                                                    (dashboard, or Telegram via n8n)
   │
   ▼
Simulated execution + incident stored in memory
```

## 3. Goals, non-goals, anti-goals

**Goals**
- Ingest real Mordor (OTRF Security-Datasets) Windows recordings and raise alerts with Sigma rules.
- A LangGraph agent that chooses its own tools and stops when confident (single-agent mode, "A").
- Human-in-the-loop approval before any response action: dashboard and Telegram (n8n).
- FastAPI backend, React dashboard, `docker compose up` works from a fresh clone.
- Eval on the Mordor datasets against their ATT&CK labels, with baselines, reported in the README.
- Langfuse tracing; tests in GitHub Actions; live demo; 60–90 s demo video.
- Stretch, "B": a supervisor + specialist-agents mode on the same codebase, measured against A.

**Non-goals**
- Real response actions. All actions are simulated and written to an action log.
- Live SIEM integration (Elastic, Splunk). Mordor replay is the only input.
- Linux/macOS logs. Windows recordings only.
- Fine-tuning models.

**Anti-goals** (failure even if it technically works)
- Any README or resume claim the code does not back.
- Spending money. Free tiers and local models only; no card added to any service.
- Eval numbers tuned on the test set (see §7 split).
- Hiding the original team project.

## 4. Constraints

- **₹0 budget.** Groq free tier (Gemini free tier as fallback) for the demo; a local 7–8B model on Ollama for eval runs.
- **Machine:** Windows 11, RTX 3060 Laptop (6 GB VRAM), 16 GB RAM. All heavy data on `D:` (`D:\projects`, Docker at `D:\DockerData`, `OLLAMA_MODELS`, `UV_CACHE_DIR`, `HF_HOME` already set).
- **Time:** about 6 working days for A, plus a hard 2-day limit for B.
- **Commits** under BRK15 (git identity already set), spread across the build.
- **Free-tier rate limits** change over time. All external calls must back off and retry, and threat-intel lookups must be cached.

## 5. Approaches considered

| | Approach | Trade-off | Decision |
|---|---|---|---|
| A | One agent with all tools in a LangGraph loop | Simplest, cheapest, often the most accurate; can't claim "multi-agent" | **Build first, ship as finished** |
| B | Supervisor routing to specialists (log investigator, threat intel, responder) | Shows multi-agent design; 2–4× tokens; routing bugs | **Stretch, added on top of A, 2-day cap; evaluated against A** |
| C | Fixed pipeline (v1 style) | No agency | **Eval baseline only** |

Revanth picked "A first, then B with a hard limit." If B misses the limit, it is dropped, the README lists it as future work, and the resume says "agent", not "multi-agent".

Data source alternatives: mock alerts (too easy to dismiss, need hand-labels) and a home lab with Atomic Red Team (2–3 extra days, disk). **Revanth picked Mordor**, because its labels come free and the data is real.

Approval channel: **Revanth picked dashboard + Telegram via n8n.**

## 6. Components

### 6.1 Data and detection
- **Source:** `OTRF/Security-Datasets`, `datasets/atomic/windows/**`. About 100 recordings. Each has a metadata YAML (`datasets/atomic/_metadata/SDWIN-*.yaml`) with `attack_mappings` (technique, sub-technique, tactics). That is the ground truth.
- **Loader:** downloads and caches recordings on `D:`, and normalises events to JSONL.
- **Detection:** Sigma rules from `SigmaHQ/sigma` (Windows rules), run over the JSONL.
  - Primary tool: pySigma's matching engine (`sigma match`, JSONL input). It is new, so it is verified on day 1.
  - Fallback: Chainsaw (`--sigma` + `--mapping`).
- **Incident grouping:** all alerts from one recording form one incident. This keeps one-incident-to-one-label for the eval.
- **Coverage is reported, not hidden.** Recordings where Sigma raises no alerts count as detection misses ("Sigma caught N/100") and are triaged separately, from a raw-event sample, as a secondary result.

### 6.2 Triage agent (A)
LangGraph `StateGraph` with a tool-calling loop. Tools:

| Tool | What it does |
|---|---|
| `search_events` | filter or aggregate the recording's events (by host, process, user, event ID, time window) |
| `threat_intel` | VirusTotal / AbuseIPDB lookup for hashes, IPs and domains, with a disk cache. Mordor is lab data, so most lookups return nothing; the agent must handle that, and the README says so. |
| `search_playbooks` | RAG over the MITRE ATT&CK technique descriptions (from the official STIX data), the v1 playbooks, and Threat Hunter Playbook notes. ChromaDB with a local embedding model. |
| `similar_incidents` | long-term memory of past incidents (ChromaDB) |
| `finish` | structured verdict (Pydantic): tactic, top 3 techniques with confidence, severity, evidence list (event references), summary, proposed actions |

- Step cap (for example 12 tool calls), then a forced `finish`.
- Every step is traced to Langfuse.

### 6.3 Approval and response
- After `finish`, proposed actions (isolate host, disable account, kill process, block IP/hash) go to an `approve` node that calls LangGraph `interrupt()`.
- State is saved with a SQLite checkpointer, so the pause survives restarts.
- The decision resumes the graph. Approved actions are "executed" (written to the action log); rejected ones are logged with the reason.
- **n8n:** when the graph pauses, the API sends the incident to an n8n webhook. n8n posts a Telegram message with Approve/Reject buttons. The button press calls back into the API. n8n runs locally in Docker, and its workflow JSON is committed to the repo.
- **Telegram is an optional compose profile** (`docker compose --profile telegram up`). Telegram callbacks need a public HTTPS URL, so the profile includes a Cloudflare quick tunnel (free, no account), and the README documents the bot token setup. A fresh clone works fully without it, with approvals in the dashboard. *(Builder-check call.)*

### 6.4 API and dashboard
- FastAPI:
  - `POST /incidents` (start triage on a recording)
  - `GET /incidents`
  - `GET /incidents/{id}` (status, steps, verdict)
  - `POST /incidents/{id}/decision`
  - `GET /incidents/{id}/stream` (server-sent events, for live step display)
  - `GET /health`
- React (Vite) dashboard:
  - incident list
  - incident page with a live agent timeline, verdict, evidence, and Approve/Reject buttons
  - eval results page

### 6.5 Stretch: multi-agent mode (B)
- A supervisor graph routing to three specialist subgraphs (log investigator, threat intel, responder) that use the same tools.
- Selected by config (`AGENT_MODE=single|multi`). Same API, same UI.
- Started only after A is shipped. Hard limit: 2 days.

## 7. Evaluation

- **Unit:** one Mordor recording = one incident = one label set.
- **Split:** about 30 recordings for development (prompt tuning allowed), about 70 held out as the test set. Test numbers are reported once the prompts are frozen.
- **Metrics:**
  - tactic accuracy (prediction matches any labelled tactic)
  - technique top-1 and top-3 accuracy (a parent technique counts for a sub-technique label; reported separately)
  - Sigma detection coverage
  - tool calls, tokens, latency and cost-equivalent per incident
- **Sigma ATT&CK tags are stripped** from everything the agents and the LLM baselines see. Most SigmaHQ rules carry `attack.tXXXX` tags, so leaving them in would mostly measure Sigma's tagging. *(Builder-check call.)*
- **Systems compared on the same test set:**
  - S, "Sigma tags only": the majority tag of the fired rules, with no LLM. It shows how much the agent adds over the rules alone.
  - C, v1's fixed 6-step pipeline, ported to Mordor input
  - a single-prompt LLM given the alert bundle
  - A, also reported with memory off
  - B, if shipped
- **Repeatability:** 3 runs on a 20-recording subset to report variance.
- **Leakage guard:** long-term memory is emptied before each eval run and only holds incidents from the dev split. It stores the agent's own verdicts, not ground-truth labels, which mirrors a real SOC's incident history. The README discloses this, and A is also reported with memory off. *(Builder-check call.)*
- **Severity** has no ground truth. It is shown, not scored.
- **Model for evals:** a local 7–8B tool-calling model via Ollama (free, run overnight). The demo uses Groq. The README states which model produced which number.

## 8. Deployment and delivery
- `docker compose up`: API, dashboard, n8n, ChromaDB data volume. Ollama runs natively on the host. Langfuse cloud is configured by API key.
- **Live demo:** Hugging Face Spaces (Docker, free CPU) serving the API and dashboard with Groq. Approvals happen in the browser only. Includes pre-recorded runs, plus a "run live" button limited by rate.
- **CI:** GitHub Actions runs pytest with fake LLM and tool clients. No API keys in CI.
- **README:**
  - pitch and GIF
  - architecture diagram
  - eval table and chart
  - design decisions (written by Revanth)
  - known limitations
  - credit to the v1 team
  - setup
- Demo video, 60–90 s. Includes the Telegram approval.

## 9. Build order (each step leaves the repo runnable, each its own commit)
1. Scaffold, config, `.env.example`, Mordor loader, Sigma detection (and coverage number).
2. Tools and single agent (A), producing a verdict from the CLI.
3. Approval interrupt and checkpointer; FastAPI.
4. React dashboard; n8n + Telegram.
5. Eval harness, baselines, test-split results; tests + CI; README. **A ships.**
6. Hugging Face Spaces deploy; demo video.
7. Stretch: B and comparison.

## 9b. If A runs late: cut order
Never cut: detection, the agent, the approval interrupt, the API and dashboard, the eval against baselines on the test split, tests and CI, the README, and the deploy.
Cut first to last:
1. Variance runs
2. Secondary raw-sample path for recordings Sigma misses
3. Eval page in the dashboard (the README table stays)
4. n8n + Telegram (kept as long as possible; it backs the resume's n8n claim and fits GrabOn's "no-code + real code" ask)

## 9a. Resume claims this must back
The current resume bullet says "LangGraph multi-agent SOC pipeline … RAG-based playbook retrieval with FastAPI endpoints and n8n workflows, retaining human approval for critical response actions." The resume will be rewritten after shipping to match exactly what shipped. "Multi-agent" stays only if B ships.

## 10. Left to the builder
- Exact Ollama model (best tool-calling model that fits 6 GB VRAM at build time) and Groq model.
- Embedding model (small, CPU-friendly).
- Exact Sigma rule subset and field mapping.
- Dashboard styling and component library.
- Folder layout inside the repo.

## 11. Known risks
- **Sigma coverage** on Mordor may be well below 100%. It is reported honestly, and missed recordings get the secondary raw-sample path.
- **A 7–8B local model's tool-calling reliability** may be weak. Mitigations: structured output with retries; if needed, run evals on Groq's free tier, slower and batched.
- **pySigma matching engine maturity.** Chainsaw is the fallback, decided on day 1.
