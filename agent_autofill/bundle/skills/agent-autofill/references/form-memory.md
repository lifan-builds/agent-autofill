# Form memory & preflight workflow

Use for multi-field web forms (also see [record-contracts.md](record-contracts.md) before calling `write_records` or `update_record_scope`).

## 1. Preflight & Retrieval

1. **Contextual / metadata preflight:** Check `get_task_context` when confirmed bundles exist. Otherwise call `match_form_fields` with value-free field metadata (`uid`, labels, required, `name`, `autocomplete`, `type`, `role`, `target_origin`, `purpose`, and flags `obscured`, `blocked`, `validation_error`, `task_specific`, `consent`, `page_default`) — never form values. With `faster-mac-use`, run `tab.prepareAutofill(purpose)` (or `fmu autofill-plan`) → `match_form_fields` (`@uid` preserved) → `tab.applyAutofill(matched_rows, values).diff()`, stopping before external submit.
2. **Act on classifications:**
   - `matched` / `ambiguous`: Pick the clearest match from value-free ranked `candidate_rows` using page context; ask one grouped question only when genuinely tied. Keep address components inside one `group_id`.
   - `credential`: Route via `match_credentials` → `request_credential` (`delivery="direct"` or `"extension"`).
   - `missing`: Run JIT capture below.
   - `consent` / `task_specific` / `page_default`: Keep task-local; never infer `task_specific` answers from profile or treat `page_default` placeholders as saved user data.
   - `transient` / `obstructed` / `validation_error`: Never save OTPs/CAPTCHAs; report blockers/errors without auto-accepting consent banners or blindly mutating values.
3. **Locators:** Prefer accessible labels and `name`/`autocomplete`/`type`/`role` over generated DOM IDs. Filling fields is preparation (no prompt needed before typing).

## 2. Just-in-Time Capture for Missing Ordinary Fields

Pause once (batching multiple missing ordinary fields) offering **use once** | **save to Agent Autofill** | **skip**, showing inline proposal details (`field_id`, `category`, `display_name`, exact `value`, `source_context: "user supplied during this form"`, `sensitivity`, `saved_scope: "any future authorized origin/purpose"`, active `target_origin`/`purpose`, `confidence`, `ambiguity`, plus narrow `profile.write` grant if needed):
- **Use once:** Keep transient for this form only.
- **Save to Agent Autofill:** Approves both the displayed entry and its narrow `profile.write` grant in one step (no second prompt unless details change) → call `write_records(..., confirmed=True)` omitting `allowed_origins`/`allowed_purposes` (stored as unrestricted `[]`). Never offer profile-save for passwords, payment fields, OTPs, tokens, or inferred page values.

## 3. Learned Mappings & Submission Gate

- Record user-requested site mappings/corrections via `record_form_mapping_feedback` (value-free labels, IDs, `group_id`, origin, purpose, outcome).
- Routine saved login submits without extra prompt; all other external submits pause showing exact `target_origin`, `purpose`, field names, masked credential/financial summary, and side effect. `agent-autofill policy form-submission` `non-financial` may skip confirmation only with zero financial fields (financial forms always require confirmation). Re-confirm if origin, amount, recipient, or values change, and verify post-submit state.
