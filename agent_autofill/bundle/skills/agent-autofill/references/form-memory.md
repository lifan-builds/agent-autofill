# Form memory & preflight workflow

Use this reference when preparing, filling, capturing missing fields for, or gating
submission of multi-field web forms. Also read [record-contracts.md](record-contracts.md)
before calling `write_records` or `update_record_scope`.

## 1. Form-field preflight & retrieval

1. **Contextual & metadata preflight:** Check `get_task_context` when confirmed
   bundles exist (mapping explicit components like `street`, `city`, `postcode`,
   `country`). Otherwise send visible field labels, required flags, stable locator
   hints (`uid`, `name`, `autocomplete`, `type`, `role`), `target_origin`, `purpose`,
   and safe state flags (`obscured`, `blocked`, `validation_error`, `task_specific`,
   `consent`, `page_default`) to `match_form_fields`—never pass form values. With
   `faster-mac-use`, call `tab.prepareAutofill(purpose)` (or `fmu autofill-plan`)
   to extract `match_form_fields_args`, `@uid`s, and `otp_handoff` in one turn;
   `match_form_fields` preserves `uid` (`@uN`) so `tab.applyAutofill(matched_rows, values).diff()`
   fills matched controls in one batch while stopping before external submit.
2. **Act on `match_form_fields` classifications:**
   - `matched` / `ambiguous`: Use the value-free ranked `candidate_rows`
     (`group_summary`, `group_label`, `is_primary`, `matches_self_profile`,
     `recipient_initials`, `state`, `country`, `confidence`, `llm_guidance`). Pick
     the clearest match from page context without pausing per field; ask one grouped
     question (e.g., home vs. work) only when genuinely tied. Keep address
     components within a single `group_id` (`list_profile_groups` ->
     `request_profile_fields(..., group_id=...)`).
   - `credential`: Route through `match_credentials` -> `request_credential`
     (`delivery="direct"` or `"extension"`).
   - `missing`: Use **Just-in-time capture** below.
   - `consent` / `task_specific` / `page_default`: Keep in current task state; never
     infer `task_specific` answers from profile records or treat `page_default`
     placeholders as saved user data.
   - `transient` / `obstructed` / `validation_error`: Never save OTPs/CAPTCHAs;
     report obstructions or validation errors without auto-accepting consent banners
     or transforming values blindly.
3. **Locate controls reliably:** Prefer accessible labels and
   `name`/`autocomplete`/`type`/`role` attributes over generated DOM IDs. Filling
   browser fields is preparation and needs no extra prompt before typing.

## 2. Just-in-time capture for missing ordinary fields

Pause once at the missing ordinary field (or batch multiple missing ordinary fields)
with a single compact check-in offering **use once** | **save to Agent Autofill** |
**skip**:

- Display the proposal card inline: `field_id`, `category`, `display_name`, exact
  ordinary `value`, `source_context: "user supplied during this form"`,
  `sensitivity`, `saved_scope: "any future authorized origin/purpose"`, active
  `target_origin`/`purpose`, `confidence`, `ambiguity`, plus narrow `profile.write`
  grant details if needed.
- **Use once** keeps the value transient for this form only.
- **Save to Agent Autofill** approves both the displayed entry and its narrow
  `profile.write` grant in one step (no second confirmation prompt unless details
  change): acquire the narrow grant if needed and call `write_records(..., confirmed=True)`.
  Never offer profile-save for passwords, payment fields, OTPs, tokens, or inferred
  page values.

## 3. Learned mappings & batch writes

- Use the standard 10-column proposal table and `write_records` vs.
  `update_record_scope` rules in [../SKILL.md](../SKILL.md) and
  [record-contracts.md](record-contracts.md).
- When the user asks to remember a site selection or correction, call
  `record_form_mapping_feedback` (stores value-free labels, IDs, `group_id`, origin,
  purpose, and outcome).

## 4. Submission confirmation specifics

Follow the confirmation boundary in [../SKILL.md](../SKILL.md): routine saved
sign-in submits without an extra prompt; all other forms stop before external submit
showing exact `target_origin`, `purpose`, selected field names, masked
credential/financial summary, and expected side effect. `agent-autofill policy form-submission`
with `non-financial` may skip confirmation only when zero financial fields are used
(financial forms always require confirmation). Re-confirm if origin, amount,
recipient, or values change, and verify post-submit page state afterward.
