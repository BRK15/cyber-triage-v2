# Build decisions

Running log of technical choices made while building, with the reason for each.

## Sigma detection engine (Task 3)
- **Chosen:** pySigma's matching engine (`sigma.matching.SigmaMatcher`), called from Python.
- **Why:** it matches rules directly against our JSON events with no query conversion. `sigma.cli`'s `windows_logsource()` derives each event's Sigma log source (e.g. Sysmon EventID 1 → `process_creation`) from its `Channel` and `EventID`, so mixed Sysmon/Security/PowerShell recordings work in one pass.
- **Spike result:** 2,426 SigmaHQ Windows rules loaded with 0 errors (~30 s). The Empire DCSync recording fired "Active Directory Replication from Non Machine Account - DcSync Indicator" (T1003.006), matching its ground-truth label.
- **Rejected:** the `sigma match` CLI (one log source per file, our recordings mix many) and Chainsaw (extra Rust binary, field mapping file).
- **Noise filter:** rules with level `informational` are dropped; they fire in nearly every recording (e.g. "User Logoff Event").
