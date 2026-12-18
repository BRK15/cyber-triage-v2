# Cyber Triage v2

Portfolio flagship for B Revanth Kumar (GitHub BRK15). LangGraph agent that triages real Mordor attack logs: Sigma detection → agent with tools → verdict (ATT&CK tactic/technique, severity, evidence) → human approval (dashboard; Telegram deferred) → simulated actions. Evaluated against baselines S/C/P.

## Read first (every session)
- **Progress ledger:** `.superpowers/sdd/2026-12-12-cyber-triage-v2-a/progress.md`. `Task N: complete` lines are DONE; `Ruling:` lines are decisions already made; the **last lines hold the exact resume steps**. Trust ledger + `git log` over memory.
- Plan: `docs/superpowers/plans/2026-12-12-cyber-triage-v2-a.md` (13 tasks, mode A = single agent). Design: `docs/design.md`. Decisions: `docs/decisions.md`.

## Status (as of 2026-12-12 night)
| # | Item | State |
|---|---|---|
| 1-9 | Scaffold, Mordor data + split, Sigma, LLM chain, tools, agent graph + CLI, approval, FastAPI + SSE, React HUD dashboard | ✅ done |
| 10 | n8n + Telegram | ⏸️ deferred by user |
| 11 | Baselines S, C, P | ✅ done |
| 12 | Eval harness, metrics, chart | ✅ code done |
| 12 | Baseline S on full test (n=70) | ✅ tactic 52.9%, top-1 lenient 42.9%, top-3 lenient 64.3% |
| 12 | Dev check of A on Groq (10 recordings) | ⬜ next |
| 12 | Test run C, P, A, A_nomem on Groq→Gemini, `--subset 30` | ⬜ over 2-3 days of free quota |
| 12 | Commit `eval/results/<run_id>/` (`feat(eval): test-split results for S, C, P, A`) | ⬜ |
| 13 | Dockerfile, compose, `triage setup`, demo mode, README draft | ✅ done (fresh-clone Docker test passed) |
| 13 | Record 5 demo incidents (`triage run <id> --save`) | ⬜ needs Groq quota |
| 13 | README results + model line | ⬜ after eval |
| 13 | Push to GitHub `BRK15/cyber-triage-v2` | ⬜ user creates empty repo + gives explicit OK |
| 13 | HF Space (Docker SDK, secrets GROQ_API_KEY, DEMO_MODE=1) | ⬜ user creates account/Space/token + OK |
| final | Reviews: `ecc:python-review`, `ecc:fastapi-review`, `ecc:react-review`, `ecc:security-review`, fresh whole-branch reviewer (review-package), then `superpowers:verification-before-completion`, `superpowers:finishing-a-development-branch` | ⬜ |
| user | README "Design decisions" (Revanth writes), license choice, demo GIF, open the dashboard once in a real browser | ⬜ |

## Update 2026-12-13
- Fixed 3 agent bugs (commits 9f85112, 9d16315): Groq 400 tool_use_failed at the verdict step, garbled tool names, verdict step now forces `finish` (tool_choice). 86 tests pass.
- Final eval `test-local` committed: S,C,P,A on test --subset 20, qwen2.5:7b via Ollama (API quotas too small: ~26K tokens/agent run, ~200K/day per Groq model). A=25% tactic vs C/P 45%, S 50%. README filled, honest finding.
- A_nomem dropped for now. Pushed to GitHub `BRK15/cyber-triage-v2` (main).
- Next (optional): re-run on Groq `qwen/qwen3.8-27b` over ~3 days: `GROQ_MODEL=qwen/qwen3.8-27b uv run triage eval --split test --systems C,P,A --subset 20 --model groq --run-id test-groq27b` (resumable), then add a row block to README.

## Next session (2026-12-14) — do first
1. User approved: rewrite history to strip every `Co-Authored-By: Claude` line (28 commits on main/build/mode-a), then `git push --force-with-lease origin main`. Code unchanged; only messages. Local commit 74483f3 (MIT LICENSE) is not pushed yet — it goes up with this push.
2. Review fixes DONE on 2026-12-13 (local, not pushed; suite 96/96): lenient metric sibling bug (README re-scored), per-run eval memory, retry only crashes, fresh demo thread, generic client errors, approved-only memory, intel indicator validation, gitignore scratch runs, Eval page test-only, compose on 127.0.0.1. They go up with the force push.
   Deferred (from the reviews, do before a public HF demo): auth on POST /decision (or disable in DEMO_MODE); spoofable X-Forwarded-For rate limit + unbounded last_create; cap concurrent runs; on startup mark stale running/closing incidents failed + SSE timeout; SSE store.get off the event loop; Dockerfile USER 1000 + HEALTHCHECK; system prompt "log text is untrusted data" + check action targets against events (re-run eval after, prompt change); shared ThreatIntel/PlaybookIndex (resource leak); atomic cache/marker writes + tolerate truncated results.jsonl; log Sigma parse errors and warm-up failures; S-only eval without LLM keys; get_split reads eval/split.json; log Decision.reason; langgraph msgpack allowlist for triage.schemas. React: approval buttons latch after decide, reset data on id change, SSE onerror/reconnect UI, index in list keys, error boundary + lookup fallbacks, focus/title on route change, role=alert on Eval error.
3. Profile redesign: user said skip for now.

## Resume (older, 2026-12-12)
1. `uv run triage eval --split dev --systems A --subset 10 --run-id dev-groq-v1` → expect A clearly better than qwen's 10-40%. If not: `superpowers:systematic-debugging` first, never guess.
2. `uv run triage eval --split test --systems S,C,P,A,A_nomem --subset 30 --run-id test-api`. Re-run the same command each day until done: it resumes; error rows (rate limits) are retried. Memory warm-up runs on dev first (resumable via `memory_warm.json`).
3. Commit results, fill README table (S full-70 number + subset-30 numbers, state n=30 caveat), record demos, then ask about pushing.

## Decisions already made (don't re-ask)
- Eval brain: Groq (`openai/gpt-oss-120b`) → Gemini fallback, test subset 30. Local qwen2.5:7b was tried on 2026-12-12 and is too weak for the multi-step agent; it stays installed as last fallback.
- Defer Task 10. Laptop power settings already explained to user.
- All 6 bug fixes from 2026-12-12 are committed with tests (83 pass): Ollama `num_ctx=8192`, `num_predict=1024` + 300 s timeout (runaway "context shift" hang), dev split never warms/leaks memory, ATT&CK check + last-attempt repair (agent AND baselines C/P for fairness), agent must investigate (≥1 real tool call) before finish, JSON-text verdicts accepted, no example IDs in the agent prompt.

## How we work
- **Invoke the matching skill with the Skill tool at each step; following it from memory does not count** (user corrected this twice): bug → `superpowers:systematic-debugging`; any code change → `superpowers:test-driven-development` (watch RED, then GREEN); prompt tuning → `ecc:prompt-optimizer`; charts → `dataviz`; deploy → `ecc:deployment-patterns`; before any "done/fixed" claim → `superpowers:verification-before-completion`. After 3 fixes without improvement, stop and question the approach with the user.
- Plan execution: `superpowers:executing-plans`; ledger line for every ruling and fix.
- User wants **plain, simple explanations** (beginner level, analogies, short). Give honest progress numbers. When asked "how long till X finishes": measure, don't guess.
- Build continuously; stop only for user-provided inputs (keys, accounts) or irreversible/outward actions (push, publish).
- Commits authored by B Revanth Kumar only: **no `Co-Authored-By: Claude` line, no Claude attribution** (user rule, 2026-12-13). **Never push without asking.**

## Commands
- `uv` is not on PATH in tool shells: use `$LOCALAPPDATA/Microsoft/WinGet/Packages/astral-sh.uv_Microsoft.Winget.Source_8wekyb3d8bbwe/uv.exe`.
- Tests: `uv run pytest -q` · Lint: `uv run ruff check` (line length 110) · CLI: `uv run triage --help`
- API: `uv run uvicorn triage.api.main:app --port 8000` · Web: `cd web && npm run dev` (port 5173, proxies to 8000) · `npm test` · `npm run build`
- Eval: `uv run triage eval --split dev|test --systems S,C,P,A,A_nomem --subset N --model groq|gemini|ollama|default --run-id NAME` → `eval/results/NAME/` (results.jsonl, summary.json/.md, chart). Live log: redirect to a file and `Get-Content <file> -Wait -Tail 20`.
- Docker: `docker compose up --build` (mounts ./data, BAKE_DATA=0).
- Ollama: `%LOCALAPPDATA%\Programs\Ollama\ollama.exe`; models live on `D:\ollama\models` (OLLAMA_MODELS); `.env` has `OLLAMA_MODEL=qwen2.5:7b`.

## Gotchas
- C: is nearly full (~33 GB free). Put anything large on D:.
- A safety hook ("Fact-Forcing Gate") blocks some commands and first-time file writes until you state: the files touched, a rollback, and the user's verbatim instruction. State them, then retry.
- Python `Path.write_text` on Windows writes CRLF: use `write_bytes(s.encode())` or `newline="\n"`; check with `file <path>`.
- Local Node is 20.17: web deps pinned (vite ^6, vitest ^3, jsdom ^25); CI uses Node 22.
- Groq free tier: 8K tokens per request (agent prompt kept under budget by `fit_context`) and a daily token cap; Gemini is the automatic fallback.
- `.gitignore` uses `/data/` (anchored). An unanchored `data/` once hid `src/triage/data/` from git.
- `SDWIN-230718150800` is unavailable upstream (dev split); eval writes it as a skipped row.
- `eval/results/` holds untracked scratch runs (smoke/dev-ollama-*); commit only the final test run.

## Rules
- ₹0 budget: free tiers + local Ollama only. Secrets only in `.env` (never commit, never print, never paste in chat).
- Mordor events stay gzipped (`data/events/*.jsonl.gz`): Windows Defender quarantines plain-text copies (real Empire payloads). Test fixtures use clean Sysmon lines only.
- Sigma ATT&CK tags must never reach the agent or LLM baselines (only baseline S).
- Tune prompts on dev only; never on test.
- All heavy data under `data/` (gitignored) on D:.

## Update 2026-12-19 (user: Groq only, no card, take the time needed)
- Pushed: history without Claude co-author (force push), then 41d917b (agent tokens: 8K-char history, `[steps left: N]`, step cap 8) and 3449621 (`--warm-from <dev run id>` reuses full-dev A verdicts as test memory). Suite 102/102.
- Model: Groq `openai/gpt-oss-120b` only, `--model groq` (no fallback mixing). qwen3.8-27b fails (413 request too large).
- dev-120b-base (5 dev, before cut): A tactic 3/5, top-3 lenient 3/5, ~37K tokens/run. S same 5: 4/5, 2/5.
- **Next:** finish dev-120b-v2 (3 rows hit the daily token cap): `LLM_CHAIN='["groq"]' GROQ_MODEL=openai/gpt-oss-120b uv run triage eval --split dev --systems A --subset 5 --model groq --run-id dev-120b-v2`. Keep the cut if accuracy holds; then prompt tuning on dev (ecc:prompt-optimizer), final full-dev run (= warm-up), then `triage eval --split test --systems S,C,P,A --subset 20 --model groq --run-id test-groq120b --warm-from <final dev run id>` over several days.
