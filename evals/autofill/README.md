# Offline Autofill benchmark

From the repository root, use Python 3.11+ with the project dependencies and Node.js 22+.

```sh
python3 scripts/run_autofill_eval.py --out baseline.json --md baseline.md
python3 scripts/run_autofill_eval.py --out current.json --md current.md --compare baseline.json
python3 -m pytest -q tests/agent_autofill/test_eval_harness.py
```

The v1 dataset has 110 synthetic cases. Each file represents one dimension. Stable IDs join
the reports across runs. The runner prints elapsed seconds separately so repeated scorecards
can be compared byte for byte. The dataset fingerprint covers the parsed JSON in all seven files.

- A failed `baseline_expected_pass` case makes the command exit 1.
- A `tracked_gap` runs the same checks and earns a pass only when its measured outcome meets the goal.
  Once a capability ships, promote the passing case to the baseline.
- `--compare` lists improvements, regressions, added and removed IDs, and changes in exposed bytes.
  Losing any previously passing case or removing a case also makes the command exit 1.
  Use a new dataset version for incompatible changes to what a case measures.

## What the results mean

The fixtures reproduce recurring workflow failures using invented records and reserved domains.
No accounts, recorded messages, browser profiles or session transcripts are required. Each case
gets a fresh in-memory Python broker. Export fixtures use temporary files.
The native Rust broker has its own parity tests under `rust/tests`.

| Dimension | What runs |
| --- | --- |
| Credential and SSO | Ranked IDs and returned metadata from the broker. Linked origins and proxy hints are seeded at rest to isolate read behavior. |
| OTP and 2FA | Real message parsing, selection and retries. Fixture adapters expose a message only after its simulated arrival. The clock advances when the broker sleeps. Alias cases use unseen senders. RFC 6238 Appendix B uses public vectors at time 59. |
| Forms | HTML snippets become control descriptors including legends, open shadow content and frame metadata. The matcher must select the specified ID and semantic or dedicated route. Any foreign persona candidate or selection fails the case. Widget cases require an explicit fill strategy. |
| Secret isolation | Exact synthetic marker bytes in the MCP JSON, stderr, logging, vault audits and simulated agent fill request. Paired extension redemption is checked separately at the trusted local boundary. |
| MCP surface | Each synthetic prompt is paired with the intended operation and arguments. The script counts actual calls after core discovery, including router list, describe and call. This tests reachability and schema ergonomics. Model tool choice is outside scope. |
| Login and session | A scripted sequence drives broker lookups and the extension's login function in isolated Node documents. Redirects recheck the account. Active-session success requires explicit recognition and zero credential reads. |
| Vault | Chrome discovery and sync consume synthetic rows at the profile-reader boundary. CSV uses the real reader and writer. Save-back runs the extension against a simulated browser credential store and reimports its output into an emptied vault. |

The exposure rate divides successful secret deliveries with any plaintext at the agent or log
boundary by all successful secret deliveries. Metadata checks and rejected delivery modes stay
outside that denominator. A rejected delivery fails its case. Bytes are counted independently
on each surface, so one plaintext value can appear twice.

For features without a production entry point yet, v1 records an unavailable outcome.
The TOTP probe expects `generate_totp(uri, timestamp=...)` in `agent_autofill.totp`.
The export probes expect file importers in `agent_autofill.importers` taking a path and broker.
Adapt those calls to the shipping interfaces when they land. The FMU probe measures broker
handle issuance only. Browser interaction, widget execution and end-to-end FMU redemption
need separate integration verification.
