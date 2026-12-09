# Form Memory & Preflight

Use for multi-field forms (see [record-contracts.md](record-contracts.md) before `write_records` / `update_record_scope`).

## 1. Preflight & Classifications

1. **Preflight:** Check `get_task_context` when confirmed bundles exist; otherwise call `match_form_fields` with value-free field metadata (`uid`, labels, required, `name`, `autocomplete`, `type`, `role`, `target_origin`, `purpose`, flags)—never form values. With `faster-mac-use`, run `tab.prepareAutofill(purpose)` (or `fmu autofill-plan`) → `match_form_fields` (preserve `@uid`) → `tab.applyAutofill(matched_rows, values).diff()`, stopping before submit.
2. **Classifications:**
   - `matched` / `ambiguous`: Pick clearest candidate from ranked `candidate_rows`; ask one grouped question only if genuinely tied. Keep address fields in one `group_id`.
   - `credential`: Route via `match_credentials` → `request_credential`.
   - `missing`: Run JIT capture below.
   - `consent` / `task_specific` / `page_default`: Keep task-local; never infer `task_specific` answers from profile or treat placeholders as saved user data.
   - `transient` / `obstructed` / `validation_error`: Never save OTPs/CAPTCHAs; report blockers without auto-accepting consent banners or blindly mutating values.
3. **Locators:** Prefer accessible labels and `name`/`autocomplete`/`type`/`role` over generated DOM IDs. Filling is preparation (no pre-typing prompt).

## 2. JIT Capture (Missing Ordinary Fields)

Pause once (batching missing ordinary fields) offering **use once** | **save to Agent Autofill** | **skip** with inline proposal details (`field_id`, `category`, `display_name`, `value`, `source_context: "user supplied during this form"`, `sensitivity`, `saved_scope`, active `target_origin`/`purpose`, `confidence`, `ambiguity`, and narrow `profile.write` grant if needed):
- **Use once:** Keep transient for this form only.
- **Save:** Approves both entry and narrow `profile.write` grant in one step → call `write_records(..., confirmed=True)` omitting `allowed_origins`/`allowed_purposes` (`[]` unrestricted). Never offer profile-save for passwords, payment fields, OTPs, tokens, or inferred page values.

## 3. Feedback & Submission Gate

- Save user-requested site mappings via `record_form_mapping_feedback` (value-free metadata only).
- Routine saved login submits without extra prompt; all other submits pause for confirmation with `target_origin`, `purpose`, field names, masked credential/financial summary, and side effect (`agent-autofill policy form-submission` `non-financial` skips only when zero financial fields exist). Re-confirm on any change and verify post-submit state.
