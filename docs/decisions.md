# Build decisions

Running log of technical choices made while building, with the reason for each.

## Sigma detection engine (Task 3)
- **Chosen:** pySigma's matching engine (`sigma.matching.SigmaMatcher`), called from Python.
- **Why:** it matches rules directly against our JSON events with no query conversion. `sigma.cli`'s `windows_logsource()` derives each event's Sigma log source (e.g. Sysmon EventID 1 → `process_creation`) from its `Channel` and `EventID`, so mixed Sysmon/Security/PowerShell recordings work in one pass.
- **Spike result:** 2,426 SigmaHQ Windows rules loaded with 0 errors (~30 s). The Empire DCSync recording fired "Active Directory Replication from Non Machine Account - DcSync Indicator" (T1003.006), matching its ground-truth label.
- **Rejected:** the `sigma match` CLI (one log source per file, our recordings mix many) and Chainsaw (extra Rust binary, field mapping file).
- **Noise filter:** rules with level `informational` are dropped; they fire in nearly every recording (e.g. "User Logoff Event").

## LLM providers (Task 4)
- **Chain:** Groq → Gemini → local Ollama, in `LLM_CHAIN` order. A provider with no key is skipped; any error (including HTTP 429 after the client's own retries) falls through to the next provider.
- **Defaults (Dec 2026 free tiers):** Groq `openai/gpt-oss-120b` (30 req/min, 8K tokens/min, 1K req/day); Gemini `gemini-3.8-flash` (~5 req/min). Groq retired Llama 3.3 from its free tier in 2026.
- **Consequence:** free-tier token limits make live runs slow (a few agent steps per minute), so eval runs use a local model through Ollama, and the live demo shows pre-recorded runs plus a rate-limited live button.
- **Retries:** each provider client's built-in exponential backoff, `max_retries=4`.

## RAG index (Task 5)
- **Contents:** 706 MITRE ATT&CK Enterprise techniques (official STIX: name, tactics, description, detection notes) plus the 5 v1 team playbooks: 711 documents.
- **Embeddings:** ChromaDB's bundled ONNX `all-MiniLM-L6-v2` (80 MB, CPU). Chosen over sentence-transformers to avoid a multi-GB PyTorch install in dev, CI and Docker.
- **Sanity check:** "DCSync directory replication" returns T1003.006 first; "brute force failed logins" returns the v1 brute-force playbook, then T1110.

## Threat intel (Task 5)
- AbuseIPDB for IPs, VirusTotal for hashes/domains; private/lab IPs are never sent. Results are cached in SQLite so repeat lookups cost nothing. Mordor is lab data, so most lookups say "internal" or "unknown"; the agent is told this is normal.
