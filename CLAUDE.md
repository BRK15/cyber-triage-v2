# Cyber Triage v2

Portfolio flagship for B Revanth Kumar (GitHub BRK15). LangGraph agent that triages real Mordor attack logs: Sigma detection → agent with tools → verdict (ATT&CK tactic/technique, severity, evidence) → human approval (dashboard + Telegram via n8n) → simulated actions. Evaluated against baselines.

## Read first
- Design (approved): `docs/design.md`
- Plan: `docs/superpowers/plans/2026-12-12-cyber-triage-v2-a.md` (13 tasks, mode A = single agent)
- **Progress ledger:** `.superpowers/sdd/2026-12-12-cyber-triage-v2-a/progress.md` — `Task N: complete` lines are DONE; `Ruling:` lines are decisions already made. Trust it + `git log` over memory.
- Build decisions log: `docs/decisions.md`

## How we work
- Execute the plan with `superpowers:executing-plans` (native), TDD per `superpowers:test-driven-development`: watch each test fail, then pass.
- Build continuously; stop only for things the user must provide (API keys) or irreversible/outward actions (push, publish).
- User reads code and preps for interviews AFTER shipping; keep messages short.
- Log skills used per task in the ledger. Planned: Task 9 `ecc:react-patterns` + `ecc:frontend-design-direction`, then `ecc:react-review`; Task 10 `ecc:docker-patterns`; Task 12 `dataviz`; Task 13 `ecc:deployment-patterns`; bugs `superpowers:systematic-debugging`; final: `ecc:python-review`, `ecc:fastapi-review`, `ecc:security-review`, fresh reviewer agent, `superpowers:verification-before-completion`.
- Commits on branch `build/mode-a`, author B Revanth Kumar, end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never push without asking.

## Commands
- Tests: `uv run pytest -q` · Lint: `uv run ruff check` · CLI: `uv run triage --help`
- API: `uv run uvicorn triage.api.main:app --port 8000`

## Rules
- ₹0 budget: free tiers + local Ollama only. Secrets only in `.env` (never commit, never paste in chat).
- Mordor events stay gzipped (`data/events/*.jsonl.gz`): Windows Defender quarantines plain-text copies (real Empire payloads). Test fixtures use clean Sysmon lines only.
- Sigma ATT&CK tags must never reach the agent or LLM baselines (only baseline S).
- All heavy data under `data/` (gitignored) on D:.

## Status at handoff (2026-12-12, evening)
Tasks 1-9, 11 complete; Task 10 (Telegram) deferred by user. Task 12 code done, eval PAUSED waiting for Groq/Gemini daily quota. Task 13 deploy code done (Docker fresh-clone test passed); demo recording, GitHub push and HF Space wait for quota and user OK.
- Local Ollama qwen2.5:7b (models on D:\ollama\models) proved too weak for the agent (dev tactic 10-40%); user chose: LLM systems on Groq->Gemini, test `--subset 30`, over 2-3 days. Resume steps are the last lines of the ledger.
- Baseline S on full test split (n=70): tactic 52.9%.
