# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Loopback-only Light & Dark HTML workbench renderer for ``/setup``.

Follows high-craft developer workbench ergonomics:
- Zero emoji or Unicode pictographs; authored consistent inline SVG icons only.
- Crisp Light and Dark themes (``prefers-color-scheme`` + explicit theme toggle).
- Strictly non-interactive on page load; every action requires an explicit click.
- Enforces disabled re-authorization on ``blocked_os_auth`` and collapsed
  Advanced disclosure for optional ``chat.db`` Full Disk Access.
"""

from __future__ import annotations

import json
from html import escape
from typing import Any

from .permissions import PERMISSION_STATES

STATE_LABELS: dict[str, str] = {
    "not_needed": "Not Needed",
    "ready": "Ready",
    "needs_action": "Needs Action",
    "requested_pending": "Pending Approval",
    "denied": "Denied",
    "restart_required": "Restart Required",
    "host_mismatch": "Host Mismatch",
    "unknown": "Unknown",
    "blocked_os_auth": "Blocked (OS Auth)",
    "unsupported": "Unsupported",
}

STATE_DESCRIPTIONS: dict[str, str] = {
    "not_needed": "Skipped or not required for your chosen task.",
    "ready": "Verified non-interactively and ready for use.",
    "needs_action": "Waiting for an explicit user action; never auto-prompted.",
    "requested_pending": "Single request submitted; bounded <=30s recheck active.",
    "denied": "Declined or cancelled; fallback remains available without auto-retry.",
    "restart_required": "Permission changed; restart the identified host app and recheck.",
    "host_mismatch": "Active executable differs from configured MCP client executable.",
    "unknown": "Helper unavailable or status unreadable; never shown as zero.",
    "blocked_os_auth": "Repeated OS auth failure; re-authorization disabled to stop prompt loops.",
    "unsupported": "Not supported on this platform or intentionally excluded.",
}

_TASK_ICONS: dict[str, str] = {
    "demo": (
        '<svg viewBox="0 0 18 18" width="18" height="18" fill="none" '
        'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<polygon points="5,3.5 14.5,9 5,14.5"/></svg>'
    ),
    "vault": (
        '<svg viewBox="0 0 18 18" width="18" height="18" fill="none" '
        'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<rect x="3.2" y="8" width="11.6" height="7.5" rx="2"/>'
        '<path d="M5.8 8V5.8a3.2 3.2 0 0 1 6.4 0V8"/></svg>'
    ),
    "browser": (
        '<svg viewBox="0 0 18 18" width="18" height="18" fill="none" '
        'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<rect x="2.5" y="3.2" width="13" height="11.6" rx="2"/>'
        '<line x1="2.5" y1="6.8" x2="15.5" y2="6.8"/>'
        '<circle cx="5" cy="5" r="0.6" fill="currentColor" stroke="none"/>'
        '<circle cx="7.2" cy="5" r="0.6" fill="currentColor" stroke="none"/></svg>'
    ),
    "messages": (
        '<svg viewBox="0 0 18 18" width="18" height="18" fill="none" '
        'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M3 4.5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H7.5L4 15.2V12.5H5a2 2 0 0 1-2-2v-6z"/></svg>'
    ),
    "mail": (
        '<svg viewBox="0 0 18 18" width="18" height="18" fill="none" '
        'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<rect x="2.5" y="4" width="13" height="10" rx="1.8"/>'
        '<path d="M3.2 5l5.8 4.4L14.8 5"/></svg>'
    ),
    "mcp": (
        '<svg viewBox="0 0 18 18" width="18" height="18" fill="none" '
        'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="4.5" cy="5" r="1.8"/>'
        '<circle cx="13.5" cy="5" r="1.8"/>'
        '<circle cx="9" cy="13.2" r="1.8"/>'
        '<line x1="6.1" y1="6" x2="7.9" y2="11.7"/>'
        '<line x1="11.9" y1="6" x2="10.1" y2="11.7"/></svg>'
    ),
}

_BRAND_SVG = (
    '<svg viewBox="0 0 22 22" width="20" height="20" fill="none" '
    'stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<rect x="3" y="3" width="16" height="16" rx="4"/>'
    '<path d="M7.5 11.2l2.3 2.3 4.8-5.1"/></svg>'
)

_SHIELD_SVG = (
    '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" '
    'stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M8 2L3 4.2v3.6c0 3.1 2.1 5.4 5 6.2 2.9-.8 5-3.1 5-6.2V4.2L8 2z"/></svg>'
)

_REFRESH_SVG = (
    '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" '
    'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M13.5 8a5.5 5.5 0 1 1-1.4-3.7"/>'
    '<polyline points="13.5 2.5 13.5 5.5 10.5 5.5"/></svg>'
)

_SUN_SVG = (
    '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" '
    'stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true">'
    '<circle cx="8" cy="8" r="2.8"/>'
    '<line x1="8" y1="1.8" x2="8" y2="3.2"/><line x1="8" y1="12.8" x2="8" y2="14.2"/>'
    '<line x1="1.8" y1="8" x2="3.2" y2="8"/><line x1="12.8" y1="8" x2="14.2" y2="8"/>'
    '<line x1="3.6" y1="3.6" x2="4.6" y2="4.6"/><line x1="11.4" y1="11.4" x2="12.4" y2="12.4"/>'
    '<line x1="12.4" y1="3.6" x2="11.4" y2="4.6"/><line x1="4.6" y1="11.4" x2="3.6" y2="12.4"/></svg>'
)

_MOON_SVG = (
    '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" '
    'stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M12.8 9.9A5.2 5.2 0 1 1 6.1 3.2a4.3 4.3 0 0 0 6.7 6.7z"/></svg>'
)

_CHEVRON_SVG = (
    '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" '
    'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<polyline points="6 4 10 8 6 12"/></svg>'
)

_CHECK_SVG = (
    '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" '
    'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<polyline points="3.2 8.2 6.5 11.4 12.8 4.8"/></svg>'
)

_SLASH_SVG = (
    '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" '
    'stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true">'
    '<circle cx="8" cy="8" r="5.5"/><line x1="4.2" y1="11.8" x2="11.8" y2="4.2"/></svg>'
)


_RAIL_LABELS: dict[str, str] = {
    "demo": "Safe Sandbox Demo",
    "vault": "Local Vault & Keychain",
    "browser": "Profile & Chrome Import",
    "messages": "Messages 2FA",
    "mail": "Mail (Gmail / IMAP)",
    "mcp": "AI Agent MCP & Bridge",
}


def _format_inline_code(text: str) -> str:
    """Escape plain text while rendering backtick-wrapped spans as <code>."""

    parts = text.split("`")
    rendered: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1 and part:
            rendered.append(f'<code class="mono inline-code">{escape(part)}</code>')
        else:
            rendered.append(escape(part))
    return "".join(rendered)


def _json_for_script(data: object) -> str:
    return (
        json.dumps(data, separators=(",", ":"), default=str)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _state_badge(state: str) -> str:
    safe_state = state if state in STATE_LABELS else "unknown"
    label = STATE_LABELS[safe_state]
    return (
        f'<span class="state-badge state-{escape(safe_state)}" '
        f'data-state="{escape(safe_state)}">'
        '<span class="state-dot" aria-hidden="true"></span>'
        f"<span>{escape(label)}</span></span>"
    )


def _render_task_details(task: dict[str, Any]) -> str:
    task_id = str(task.get("id", ""))
    state = str(task.get("state", "unknown"))
    details = task.get("details", {}) if isinstance(task.get("details"), dict) else {}

    if task_id == "demo":
        walkthrough = details.get("walkthrough") or []
        if walkthrough:
            rows = "".join(
                f'<li class="walkthrough-item">{_CHECK_SVG}<span>{escape(str(step.get("step", step)))}</span></li>'
                for step in walkthrough
            )
            return f'<ul class="walkthrough-list">{rows}</ul>'
        return (
            '<div class="meta-strip">'
            '<div class="meta-cell"><span class="meta-label">Database</span><span class="meta-val mono">:memory:</span></div>'
            '<div class="meta-cell"><span class="meta-label">Keychain reads</span><span class="meta-val mono">0</span></div>'
            '<div class="meta-cell"><span class="meta-label">Real user data</span><span class="meta-val">Never touched</span></div>'
            "</div>"
        )

    if task_id == "vault":
        resolved_exe = str(details.get("resolved_executable") or details.get("executable") or "")
        runtime = str(details.get("runtime") or "python")
        vault_path = str(details.get("vault_path") or "~/.agent-autofill.sqlite3")
        diag_cmd = str(details.get("diagnostic_command") or "")
        os_status = details.get("os_status")
        blocks: list[str] = [
            '<div class="path-box">'
            '<div class="path-row">'
            f'<span class="path-label">Active executable <span class="runtime-tag">{escape(runtime)}</span></span>'
            f'<div class="code-line"><code class="mono">{escape(resolved_exe)}</code>'
            f'<button type="button" class="btn-inline" data-copy="{escape(resolved_exe)}">Copy</button></div>'
            "</div>"
            '<div class="path-row">'
            '<span class="path-label">Encrypted vault path</span>'
            f'<div class="code-line"><code class="mono">{escape(vault_path)}</code></div>'
            "</div>"
            "</div>"
        ]
        if state == "blocked_os_auth":
            status_tag = f"OSStatus {os_status}" if os_status is not None else "Always Allow verification failed"
            blocks.append(
                '<div class="callout callout-blocked" role="alert">'
                f'<div class="callout-title">Automatic re-authorization stopped ({escape(status_tag)})</div>'
                f'<p class="callout-text">{_format_inline_code(str(task.get("next_action", "")))}</p>'
                '<div class="code-line code-line-boxed">'
                f'<code class="mono">{escape(diag_cmd)}</code>'
                f'<button type="button" class="btn-inline" data-copy="{escape(diag_cmd)}">Copy diagnostic</button>'
                "</div>"
                "</div>"
            )
        elif state == "host_mismatch":
            mismatches = details.get("mismatches") or []
            if mismatches:
                first = mismatches[0]
                blocks.append(
                    '<div class="callout callout-mismatch">'
                    '<div class="callout-title">Keychain ACL executable mismatch detected</div>'
                    '<p class="callout-text">macOS Login Keychain grants access per executable binary. '
                    f'Your {escape(str(first.get("client", "MCP")))} client is configured for '
                    f'<code class="mono">{escape(str(first.get("resolved_executable", "")))}</code> '
                    f'({escape(str(first.get("runtime", "")))}), which does not share ACLs with '
                    f'<code class="mono">{escape(resolved_exe)}</code>.</p>'
                    "</div>"
                )
        elif task.get("next_action") and state not in {"ready", "not_needed"}:
            blocks.append(
                f'<div class="callout callout-info"><p class="callout-text">{escape(str(task["next_action"]))}</p></div>'
            )
        touch_note = str(details.get("touch_id_note") or "")
        if touch_note:
            blocks.append(f'<p class="footnote">{escape(touch_note)}</p>')
        return "".join(blocks)

    if task_id == "browser":
        web_present = bool(details.get("web_data_present"))
        login_present = bool(details.get("login_data_present"))
        profile_path = str(details.get("profile_path") or "Not detected")
        return (
            '<div class="split-notes">'
            '<div class="split-item">'
            '<div class="split-head"><strong>Web Data (Addresses &amp; Cards)</strong>'
            f'<span class="mini-pill {"mini-ok" if web_present else "mini-muted"}">'
            f'{"Found · 0 TCC" if web_present else "Not found"}</span></div>'
            '<p class="muted-sm">Row-by-row review before saving. Triggers zero Keychain or macOS privacy dialogs.</p>'
            "</div>"
            '<div class="split-item">'
            '<div class="split-head"><strong>Login Data (Optional Passwords)</strong>'
            f'<span class="mini-pill {"mini-warn" if login_present else "mini-muted"}">'
            f'{"Opt-in · Safe Storage" if login_present else "Not found"}</span></div>'
            f'<p class="muted-sm">{escape(str(details.get("password_notice", "")))}</p>'
            "</div>"
            "</div>"
            f'<div class="path-single"><span class="meta-label">Chrome Default profile:</span> <code class="mono">{escape(profile_path)}</code></div>'
            f'<p class="footnote">{escape(str(details.get("contacts_note", "")))}</p>'
        )

    if task_id == "messages":
        sock_ok = bool(details.get("fmu_socket_present"))
        ax_trusted = details.get("ax_trusted")
        app_running = bool(details.get("messages_app_running"))
        ax_label = "Granted" if ax_trusted is True else "Not granted" if ax_trusted is False else "Unknown"
        raw_adv = details.get("advanced_fda")
        adv: dict[str, Any] = raw_adv if isinstance(raw_adv, dict) else {}
        blocks = [
            '<div class="meta-strip">'
            f'<div class="meta-cell"><span class="meta-label">fmu-ax socket</span><span class="meta-val">{"Connected" if sock_ok else "Not running"}</span></div>'
            f'<div class="meta-cell"><span class="meta-label">Accessibility (axTrusted)</span><span class="meta-val">{escape(ax_label)}</span></div>'
            f'<div class="meta-cell"><span class="meta-label">Messages.app</span><span class="meta-val">{"Running" if app_running else "Not running"}</span></div>'
            "</div>"
        ]
        if state in {"denied", "needs_action", "requested_pending", "unknown"} and task.get("next_action"):
            callout_cls = "callout-blocked" if state == "denied" else "callout-info"
            blocks.append(
                f'<div class="callout {callout_cls}">'
                '<div class="callout-title">Zero-FDA Accessibility path</div>'
                f'<p class="callout-text">{_format_inline_code(str(task["next_action"]))}</p>'
                "</div>"
            )
        adv_title = str(adv.get("title") or "Advanced: Read-only chat.db mode (not recommended)")
        adv_warn = str(adv.get("warning") or "")
        adv_cmd = str(adv.get("cli_command") or "agent-autofill messages-add --backend db")
        blocks.append(
            '<details class="advanced-disclosure" data-advanced-fda="true">'
            f'<summary class="advanced-summary">{_CHEVRON_SVG}<span>{escape(adv_title)}</span></summary>'
            '<div class="advanced-body">'
            f'<p class="muted-sm">{escape(adv_warn)}</p>'
            '<div class="code-line code-line-boxed">'
            f'<code class="mono">{escape(adv_cmd)}</code>'
            f'<button type="button" class="btn-inline" data-copy="{escape(adv_cmd)}">Copy</button>'
            "</div>"
            "</div>"
            "</details>"
        )
        return "".join(blocks)

    if task_id == "mail":
        configured = int(details.get("configured_count") or 0)
        ready = int(details.get("ready_count") or 0)
        return (
            '<div class="meta-strip">'
            '<div class="meta-cell"><span class="meta-label">Supported providers</span><span class="meta-val">Gmail OAuth · IMAP · Thunderbird</span></div>'
            f'<div class="meta-cell"><span class="meta-label">Configured mailboxes</span><span class="meta-val mono">{ready} / {configured} ready</span></div>'
            '<div class="meta-cell"><span class="meta-label">Apple Mail</span><span class="meta-val">Not used (0 TCC)</span></div>'
            "</div>"
            f'<p class="footnote">{escape(str(details.get("apple_mail_note", "")))}</p>'
        )

    if task_id == "mcp":
        clients = details.get("configured_clients") or []
        mismatches = details.get("mismatches") or []
        active_exe = str(details.get("active_resolved_executable") or "")
        active_rt = str(details.get("active_runtime") or "python")
        blocks = []
        if mismatches:
            first = mismatches[0]
            blocks.append(
                '<div class="callout callout-mismatch" data-host-mismatch="true">'
                '<div class="callout-title">Host executable mismatch between CLI and MCP client</div>'
                '<div class="compare-grid">'
                '<div class="compare-col">'
                f'<span class="meta-label">Active process <span class="runtime-tag">{escape(active_rt)}</span></span>'
                f'<code class="mono">{escape(active_exe)}</code>'
                "</div>"
                '<div class="compare-col">'
                f'<span class="meta-label">Configured in {escape(str(first.get("client", "client")))} '
                f'<span class="runtime-tag">{escape(str(first.get("runtime", "unknown")))}</span></span>'
                f'<code class="mono">{escape(str(first.get("resolved_executable", "")))}</code>'
                "</div>"
                "</div>"
                f'<p class="callout-text">{_format_inline_code(str(task.get("next_action", "")))}</p>'
                "</div>"
            )
        if clients:
            rows = "".join(
                "<tr>"
                f'<td><strong>{escape(str(c.get("client", "")))}</strong></td>'
                f'<td><span class="runtime-tag">{escape(str(c.get("runtime", "unknown")))}</span></td>'
                f'<td><code class="mono">{escape(str(c.get("resolved_executable", c.get("command", ""))))}</code></td>'
                f'<td><span class="mini-pill {"mini-ok" if c.get("matches_active") else "mini-mismatch"}">'
                f'{"Aligned" if c.get("matches_active") else "Mismatch"}</span></td>'
                "</tr>"
                for c in clients
            )
            blocks.append(
                '<div class="table-wrap"><table class="client-table">'
                "<thead><tr><th>Client</th><th>Runtime</th><th>Executable</th><th>Match</th></tr></thead>"
                f"<tbody>{rows}</tbody></table></div>"
            )
        else:
            blocks.append(
                '<div class="meta-strip">'
                '<div class="meta-cell"><span class="meta-label">Detected MCP clients</span><span class="meta-val">None configured yet</span></div>'
                '<div class="meta-cell"><span class="meta-label">Fill bridge</span><span class="meta-val mono">127.0.0.1:8766 (8h pairing)</span></div>'
                "</div>"
            )
        return "".join(blocks)

    return ""


def _render_task_card(task: dict[str, Any]) -> str:
    task_id = str(task.get("id", ""))
    index = int(task.get("index", 0))
    title = str(task.get("title", ""))
    category = str(task.get("category", "vault"))
    perm_summary = str(task.get("permission_summary", ""))
    est_time = str(task.get("estimated_time", ""))
    state = str(task.get("state", "unknown"))
    skipped = bool(task.get("skipped", False))
    why = str(task.get("why", ""))
    cli_cmd = str(task.get("cli_command", ""))
    primary = task.get("primary_action")
    secondary = task.get("secondary_action")
    icon_svg = _TASK_ICONS.get(task_id, _TASK_ICONS["vault"])

    primary_html = ""
    if isinstance(primary, dict):
        disabled_attr = " disabled aria-disabled=\"true\"" if primary.get("disabled") else ""
        btn_cls = "btn btn-primary btn-disabled" if primary.get("disabled") else "btn btn-primary"
        primary_html = (
            f'<button type="button" class="{btn_cls}" data-action="{escape(str(primary["id"]))}" '
            f'data-task="{escape(task_id)}"{disabled_attr}>{escape(str(primary["label"]))}</button>'
        )

    secondary_html = ""
    if isinstance(secondary, dict):
        secondary_html = (
            f'<button type="button" class="btn btn-secondary" data-action="{escape(str(secondary["id"]))}" '
            f'data-task="{escape(task_id)}">{escape(str(secondary["label"]))}</button>'
        )

    skip_action = "unskip_task" if skipped else "skip_task"
    skip_label = "Restore" if skipped else "Skip"

    card_cls = f"task-card state-card-{escape(state)}"
    if skipped:
        card_cls += " is-skipped"

    return (
        f'<article class="{card_cls}" id="task-{escape(task_id)}" '
        f'data-task-id="{escape(task_id)}" data-category="{escape(category)}" data-state="{escape(state)}">'
        '<div class="task-head">'
        '<div class="task-title-group">'
        f'<span class="task-icon" aria-hidden="true">{icon_svg}</span>'
        '<div class="task-title-text">'
        f'<h2><span class="task-index">{index}</span> {escape(title)}</h2>'
        f'<div class="task-meta">{escape(perm_summary)} <span class="sep" aria-hidden="true">/</span> {escape(est_time)}</div>'
        "</div>"
        "</div>"
        '<div class="task-head-right">'
        f"{_state_badge(state)}"
        f'<button type="button" class="btn-ghost" data-action="{skip_action}" data-task="{escape(task_id)}">{skip_label}</button>'
        "</div>"
        "</div>"
        f'<p class="task-why">{escape(why)}</p>'
        f'<div class="task-details">{_render_task_details(task)}</div>'
        '<div class="task-foot">'
        f'<div class="task-actions">{primary_html}{secondary_html}</div>'
        '<div class="cli-chip">'
        f'<code class="mono">{escape(cli_cmd)}</code>'
        f'<button type="button" class="btn-inline" data-copy="{escape(cli_cmd)}">Copy</button>'
        "</div>"
        "</div>"
        "</article>"
    )


def build_setup_html(
    snapshot: dict[str, Any],
    *,
    capability: str,
    nonce: str,
    initial_theme: str = "system",
) -> str:
    """Render the Light & Dark task-first ``/setup`` onboarding workbench HTML."""

    theme_attr = (
        f' data-theme="{escape(initial_theme)}"'
        if initial_theme in {"light", "dark"}
        else ""
    )
    tasks = snapshot.get("tasks", []) if isinstance(snapshot.get("tasks"), list) else []
    counts = snapshot.get("counts", {}) if isinstance(snapshot.get("counts"), dict) else {}
    ready_count = int(counts.get("ready", 0))
    attention_count = int(counts.get("needs_action", 0))
    blocked_count = int(counts.get("blocked", 0))
    active_runtime = str(snapshot.get("active_runtime", "python"))
    active_exe = str(snapshot.get("active_executable", ""))

    rail_items = "".join(
        f'<a class="rail-item" href="#task-{escape(str(t["id"]))}" data-rail-task="{escape(str(t["id"]))}">'
        f'<span class="rail-num">{int(t["index"])}</span>'
        f'<span class="rail-name">{escape(_RAIL_LABELS.get(str(t["id"]), str(t["title"])))}</span>'
        f'<span class="rail-dot state-dot-only state-{escape(str(t["state"]))}" '
        f'title="{escape(STATE_LABELS.get(str(t["state"]), "Unknown"))}"></span>'
        "</a>"
        for t in tasks
    )

    cards_html = "".join(_render_task_card(t) for t in tasks)

    legend_rows = "".join(
        '<div class="legend-item">'
        f"{_state_badge(st)}"
        f'<span class="legend-desc">{escape(STATE_DESCRIPTIONS[st])}</span>'
        "</div>"
        for st in PERMISSION_STATES
    )

    embedded_state = _json_for_script(snapshot)
    embedded_meta = _json_for_script(
        {"token": capability, "initialTheme": initial_theme}
    )

    return f"""<!doctype html>
<html lang="en"{theme_attr}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Agent Autofill · Setup Workbench</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: #f3f7f7;
  --surface: #ffffff;
  --surface-sub: #f1f3f7;
  --rail: #eef0f5;
  --border: #dadfe8;
  --border-strong: #c5ccd8;
  --ink: #132d3e;
  --ink-2: #3a4354;
  --muted: #586274;
  --accent: #006859;
  --accent-hover: #004d44;
  --accent-ink: #ffffff;
  --accent-soft: #e1f5ee;
  --focus: #214fd1;
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
  --shadow-card: 0 2px 8px rgba(15, 23, 42, 0.04);

  /* 10-state semantic tokens (Light >=4.5:1 contrast) */
  --st-ready-fg: #0b6e4e;
  --st-ready-bg: #e4f6ee;
  --st-ready-bd: #b5e4d0;
  --st-not-needed-fg: #4b5566;
  --st-not-needed-bg: #eceff4;
  --st-not-needed-bd: #d5dbe5;
  --st-needs-action-fg: #1c44b5;
  --st-needs-action-bg: #e8efff;
  --st-needs-action-bd: #bfd3ff;
  --st-pending-fg: #8c4f00;
  --st-pending-bg: #fff4de;
  --st-pending-bd: #f0d093;
  --st-denied-fg: #a82237;
  --st-denied-bg: #fdecef;
  --st-denied-bd: #f5bcc5;
  --st-restart-fg: #944406;
  --st-restart-bg: #fff0e3;
  --st-restart-bd: #f3c49f;
  --st-mismatch-fg: #542eb0;
  --st-mismatch-bg: #f1ebff;
  --st-mismatch-bd: #d1c0fb;
  --st-blocked-fg: #99192d;
  --st-blocked-bg: #fce6ea;
  --st-blocked-bd: #f1adb8;
  --st-unknown-fg: #59544c;
  --st-unknown-bg: #f0eee8;
  --st-unknown-bd: #d8d4c9;
  --st-unsupported-fg: #565f70;
  --st-unsupported-bg: #eef0f4;
  --st-unsupported-bd: #d6dbe4;

  --callout-blocked-bg: #fdf2f4;
  --callout-blocked-bd: #efb6c0;
  --callout-mismatch-bg: #f6f2ff;
  --callout-mismatch-bd: #d4c4fc;
  --callout-info-bg: #f2f6ff;
  --callout-info-bd: #c8d8fc;
}}

@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{
    --bg: #0e1015;
    --surface: #161922;
    --surface-sub: #1c202b;
    --rail: #12151d;
    --border: #262c39;
    --border-strong: #374052;
    --ink: #edf0f6;
    --ink-2: #c5ccd9;
    --muted: #939eb2;
    --accent: #79e3c6;
    --accent-hover: #9ff2db;
    --accent-ink: #0a1020;
    --accent-soft: #193c3b;
    --focus: #7ca0ff;
    --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
    --shadow-card: 0 2px 10px rgba(0, 0, 0, 0.25);

    --st-ready-fg: #66e3b5;
    --st-ready-bg: #102a21;
    --st-ready-bd: #1d503e;
    --st-not-needed-fg: #9da6b8;
    --st-not-needed-bg: #1d222c;
    --st-not-needed-bd: #313847;
    --st-needs-action-fg: #8eb0ff;
    --st-needs-action-bg: #15223d;
    --st-needs-action-bd: #274074;
    --st-pending-fg: #f5be5b;
    --st-pending-bg: #2c200d;
    --st-pending-bd: #563e18;
    --st-denied-fg: #ff8c9d;
    --st-denied-bg: #32161c;
    --st-denied-bd: #602935;
    --st-restart-fg: #f7a96c;
    --st-restart-bg: #2e1c10;
    --st-restart-bd: #5c361d;
    --st-mismatch-fg: #bfa6ff;
    --st-mismatch-bg: #22193a;
    --st-mismatch-bd: #443173;
    --st-blocked-fg: #ff8596;
    --st-blocked-bg: #38141c;
    --st-blocked-bd: #6d2635;
    --st-unknown-fg: #b8b2a6;
    --st-unknown-bg: #24221e;
    --st-unknown-bd: #403c34;
    --st-unsupported-fg: #929cae;
    --st-unsupported-bg: #1c2029;
    --st-unsupported-bd: #303746;

    --callout-blocked-bg: #251318;
    --callout-blocked-bd: #5e2431;
    --callout-mismatch-bg: #1d1730;
    --callout-mismatch-bd: #41306e;
    --callout-info-bg: #141e35;
    --callout-info-bd: #273c6b;
  }}
}}

:root[data-theme="dark"] {{
  color-scheme: dark;
  --bg: #0e1015;
  --surface: #161922;
  --surface-sub: #1c202b;
  --rail: #12151d;
  --border: #262c39;
  --border-strong: #374052;
  --ink: #edf0f6;
  --ink-2: #c5ccd9;
  --muted: #939eb2;
  --accent: #79e3c6;
  --accent-hover: #9ff2db;
  --accent-ink: #0a1020;
  --accent-soft: #193c3b;
  --focus: #7ca0ff;
  --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
  --shadow-card: 0 2px 10px rgba(0, 0, 0, 0.25);

  --st-ready-fg: #66e3b5;
  --st-ready-bg: #102a21;
  --st-ready-bd: #1d503e;
  --st-not-needed-fg: #9da6b8;
  --st-not-needed-bg: #1d222c;
  --st-not-needed-bd: #313847;
  --st-needs-action-fg: #8eb0ff;
  --st-needs-action-bg: #15223d;
  --st-needs-action-bd: #274074;
  --st-pending-fg: #f5be5b;
  --st-pending-bg: #2c200d;
  --st-pending-bd: #563e18;
  --st-denied-fg: #ff8c9d;
  --st-denied-bg: #32161c;
  --st-denied-bd: #602935;
  --st-restart-fg: #f7a96c;
  --st-restart-bg: #2e1c10;
  --st-restart-bd: #5c361d;
  --st-mismatch-fg: #bfa6ff;
  --st-mismatch-bg: #22193a;
  --st-mismatch-bd: #443173;
  --st-blocked-fg: #ff8596;
  --st-blocked-bg: #38141c;
  --st-blocked-bd: #6d2635;
  --st-unknown-fg: #b8b2a6;
  --st-unknown-bg: #24221e;
  --st-unknown-bd: #403c34;
  --st-unsupported-fg: #929cae;
  --st-unsupported-bg: #1c2029;
  --st-unsupported-bd: #303746;

  --callout-blocked-bg: #251318;
  --callout-blocked-bd: #5e2431;
  --callout-mismatch-bg: #1d1730;
  --callout-mismatch-bd: #41306e;
  --callout-info-bg: #141e35;
  --callout-info-bd: #273c6b;
}}

:root[data-theme="light"] {{
  color-scheme: light;
}}

* {{ box-sizing: border-box; }}
::selection {{ background: var(--accent-soft); color: var(--ink); }}

body {{
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font: 14px/1.55 -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", system-ui, sans-serif;
  -webkit-font-smoothing: antialiased;
}}

.mono {{
  font-family: "SF Mono", ui-monospace, "JetBrains Mono", Menlo, Consolas, monospace;
  font-size: 0.8125rem;
  font-variant-numeric: tabular-nums;
}}

a {{ color: var(--accent); text-decoration: none; }}
a:hover {{ text-decoration: underline; text-underline-offset: 3px; }}
:focus-visible {{ outline: 2px solid var(--focus); outline-offset: 2px; border-radius: 6px; }}

/* Setup controls */
.topbar {{ position: sticky; top: 0; z-index: 20; background: #132d3e; color: white; }}
.topbar :focus-visible {{ outline-color: #80ebce; }}
.topbar-inner,.brand,.loopback-chip,.topbar-controls,.readiness,.summary-counts {{
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
}}
.topbar-inner {{ max-width: 1220px; margin: auto; padding: 12px 24px; justify-content: space-between; }}
.brand {{ font-size: 1rem; font-weight: 650; gap: 8px; }}
.brand-mark {{ display: flex; color: #80ebce; }}
.brand-mark svg {{ width: 28px; height: 28px; }}
.brand-sep,.brand-sub {{ color: #c2d5e0; font-weight: 500; font-size: .9rem; }}
.loopback-chip {{ color: #a7f0d9; font-size: .8rem; gap: 4px; font-weight: 500; margin-left: 8px; }}
.readiness {{ justify-content: space-between; border-block: 1px solid var(--border); padding-block: 10px; margin-bottom: 14px; gap: 6px; }}
.summary-counts {{ font-size: .88rem; font-variant-numeric: tabular-nums; color: var(--ink-2); gap: 18px; }}
.summary-counts .cnt {{ font-size: 1.12rem; font-weight: 650; }}
.summary-counts .cnt-ready {{ color: var(--st-ready-fg); }}
.summary-counts .cnt-attn {{ color: var(--st-needs-action-fg); }}
.summary-counts .cnt-blocked {{ color: var(--st-blocked-fg); }}

.theme-switch {{
  display: inline-flex;
  padding: 2px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-sub);
}}

.theme-btn {{
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px 9px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--muted);
  font: inherit;
  font-size: 0.76rem;
  font-weight: 550;
  cursor: pointer;
  transition: background 150ms ease, color 150ms ease;
}}

.theme-btn:hover {{ color: var(--ink); }}
.theme-btn[aria-pressed="true"] {{
  background: var(--surface);
  color: var(--ink);
  box-shadow: var(--shadow-sm);
}}

/* Shell */
.shell {{
  max-width: 1220px;
  margin: 0 auto;
  padding: 28px 24px 56px;
  display: grid;
  grid-template-columns: 276px minmax(0, 1fr);
  gap: 28px;
  align-items: start;
}}

/* Task navigation */
aside {{ position: sticky; top: 84px; max-height: calc(100dvh - 96px); overflow: auto; }}
.rail summary {{ cursor: pointer; font-weight: 650; font-size: 1rem; padding: 6px; }}
.rail-panel {{ margin: 18px 6px 0; border-top: 1px solid var(--border); padding-top: 16px; }}
.rail-heading {{ margin: 0 0 10px; font-size: .94rem; }}
.rail-nav {{ margin-top: 10px; display: flex; flex-direction: column; gap: 3px; }}

.rail-item {{
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 10px 9px;
  border-radius: 8px;
  color: var(--ink-2);
  font-size: 0.835rem;
  font-weight: 500;
  transition: background 150ms ease, color 150ms ease;
}}

.rail-item:hover,.rail-item:focus-visible {{
  background: var(--accent-soft);
  color: var(--ink);
  text-decoration: none;
}}

.rail-num {{
  display: inline-grid;
  place-items: center;
  width: 20px;
  height: 20px;
  border-radius: 5px;
  background: var(--surface-sub);
  border: 1px solid var(--border);
  color: var(--muted);
  font-size: 0.73rem;
  font-weight: 650;
  font-variant-numeric: tabular-nums;
  flex: none;
}}

.rail-name {{
  flex: 1;
  min-width: 0;
  overflow-wrap: anywhere;
}}

.rail-dot {{
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex: none;
}}

.scope-list {{
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}}

.scope-list li {{
  display: flex;
  align-items: flex-start;
  gap: 8px;
  font-size: 0.8rem;
  line-height: 1.4;
  color: var(--ink-2);
}}

.scope-icon {{ color: var(--muted); flex: none; margin-top: 2px; }}

.runtime-meta {{
  font-size: 0.78rem;
  color: var(--muted);
  word-break: break-all;
}}

.runtime-meta code {{
  display: block;
  margin-top: 5px;
  padding: 6px 8px;
  border-radius: 7px;
  background: var(--surface-sub);
  border: 1px solid var(--border);
  color: var(--ink-2);
  font-size: 0.73rem;
}}

/* Main column */
.main-head {{ margin-bottom: 18px; }}

h1 {{
  margin: 0 0 6px;
  font-size: 1.95rem;
  font-weight: 700;
  letter-spacing: -0.025em;
  line-height: 1.2;
  color: var(--ink);
}}

.lead {{
  margin: 0 0 14px;
  max-width: 68ch;
  color: var(--muted);
  font-size: 0.92rem;
}}

.toolbar-row {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}}

.filters {{ display: flex; flex-wrap: wrap; gap: 6px; }}

.filter-pill {{
  padding: 8px 12px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--ink-2);
  font: inherit;
  font-size: 0.8rem;
  font-weight: 550;
  cursor: pointer;
  transition: background 150ms ease, border-color 150ms ease, color 150ms ease;
}}

.filter-pill:hover {{ border-color: var(--border-strong); color: var(--ink); }}
.filter-pill[aria-pressed="true"] {{
  background: var(--accent);
  color: var(--accent-ink);
}}

.live-banner {{
  min-height: 24px;
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 0.8rem;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}}

.live-banner.is-pending {{ color: var(--st-pending-fg); font-weight: 550; }}

/* Task Cards */
.task-list {{ display: flex; flex-direction: column; gap: 14px; }}

.task-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px 20px;
  box-shadow: var(--shadow-card);
  scroll-margin-top: 76px;
  transition: border-color 160ms ease, opacity 160ms ease;
}}

.task-card.state-card-blocked_os_auth {{ border-color: var(--st-blocked-bd); }}
.task-card.state-card-host_mismatch {{ border-color: var(--st-mismatch-bd); }}
.task-card.is-skipped {{ opacity: 0.72; }}
.task-card.is-hidden {{ display: none; }}

.task-head {{
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  margin-bottom: 10px;
}}

.task-title-group {{ display: flex; align-items: flex-start; gap: 12px; min-width: 0; }}

.task-icon {{
  display: inline-grid;
  place-items: center;
  width: 34px;
  height: 34px;
  border-radius: 9px;
  border: 1px solid var(--border);
  background: var(--surface-sub);
  color: var(--ink-2);
  flex: none;
}}

.task-title-text h2 {{
  margin: 0;
  font-size: 1.15rem;
  font-weight: 650;
  letter-spacing: -0.015em;
  line-height: 1.3;
  color: var(--ink);
  display: flex;
  align-items: center;
  gap: 7px;
}}

.task-index {{
  font-size: 0.78rem;
  font-weight: 650;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}}

.task-meta {{
  margin-top: 2px;
  font-size: 0.8rem;
  color: var(--muted);
}}

.sep {{ opacity: 0.5; margin: 0 3px; }}

.task-head-right {{
  display: flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}}

.task-why {{
  margin: 0 0 12px;
  max-width: 70ch;
  color: var(--ink-2);
  font-size: 0.875rem;
}}

/* 10-state badge pills */
.state-badge {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 9px;
  border-radius: 999px;
  border: 1px solid transparent;
  font-size: 0.75rem;
  font-weight: 600;
  white-space: nowrap;
  letter-spacing: -0.005em;
}}

.state-dot {{ width: 7px; height: 7px; border-radius: 50%; background: currentColor; flex: none; }}

.state-ready {{ color: var(--st-ready-fg); background: var(--st-ready-bg); border-color: var(--st-ready-bd); }}
.state-not_needed {{ color: var(--st-not-needed-fg); background: var(--st-not-needed-bg); border-color: var(--st-not-needed-bd); }}
.state-needs_action {{ color: var(--st-needs-action-fg); background: var(--st-needs-action-bg); border-color: var(--st-needs-action-bd); }}
.state-requested_pending {{ color: var(--st-pending-fg); background: var(--st-pending-bg); border-color: var(--st-pending-bd); }}
.state-denied {{ color: var(--st-denied-fg); background: var(--st-denied-bg); border-color: var(--st-denied-bd); }}
.state-restart_required {{ color: var(--st-restart-fg); background: var(--st-restart-bg); border-color: var(--st-restart-bd); }}
.state-host_mismatch {{ color: var(--st-mismatch-fg); background: var(--st-mismatch-bg); border-color: var(--st-mismatch-bd); }}
.state-blocked_os_auth {{ color: var(--st-blocked-fg); background: var(--st-blocked-bg); border-color: var(--st-blocked-bd); }}
.state-unknown {{ color: var(--st-unknown-fg); background: var(--st-unknown-bg); border-color: var(--st-unknown-bd); }}
.state-unsupported {{ color: var(--st-unsupported-fg); background: var(--st-unsupported-bg); border-color: var(--st-unsupported-bd); }}

.state-dot-only.state-ready {{ background: var(--st-ready-fg); }}
.state-dot-only.state-not_needed {{ background: var(--st-not-needed-fg); }}
.state-dot-only.state-needs_action {{ background: var(--st-needs-action-fg); }}
.state-dot-only.state-requested_pending {{ background: var(--st-pending-fg); }}
.state-dot-only.state-denied {{ background: var(--st-denied-fg); }}
.state-dot-only.state-restart_required {{ background: var(--st-restart-fg); }}
.state-dot-only.state-host_mismatch {{ background: var(--st-mismatch-fg); }}
.state-dot-only.state-blocked_os_auth {{ background: var(--st-blocked-fg); }}
.state-dot-only.state-unknown {{ background: var(--st-unknown-fg); }}
.state-dot-only.state-unsupported {{ background: var(--st-unsupported-fg); }}

/* Details & diagnostics */
.task-details {{ display: flex; flex-direction: column; gap: 10px; }}

.meta-strip {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 170px), 1fr));
  gap: 8px;
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--surface-sub);
  border: 1px solid var(--border);
}}

.meta-cell {{ display: flex; flex-direction: column; gap: 2px; min-width: 0; }}
.meta-label {{ font-size: 0.72rem; font-weight: 600; color: var(--muted); }}
.meta-val {{ font-size: 0.83rem; font-weight: 550; color: var(--ink); }}

.path-box {{
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--surface-sub);
  border: 1px solid var(--border);
}}

.path-row {{ display: flex; flex-direction: column; gap: 4px; }}
.path-label {{ display: inline-flex; align-items: center; gap: 6px; font-size: 0.74rem; font-weight: 600; color: var(--muted); }}

.path-single {{
  font-size: 0.8rem;
  color: var(--ink-2);
  word-break: break-all;
}}

.runtime-tag {{
  display: inline-block;
  padding: 1px 6px;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink-2);
  font-size: 0.7rem;
  font-weight: 600;
  text-transform: lowercase;
}}

.code-line {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}}

.code-line code {{
  overflow-wrap: anywhere;
  color: var(--ink);
}}

.code-line-boxed {{
  padding: 7px 10px;
  border-radius: 8px;
  background: var(--surface);
  border: 1px solid var(--border);
  margin-top: 6px;
}}

.callout {{
  padding: 12px 14px;
  border-radius: 9px;
  border: 1px solid var(--border);
}}

.callout-blocked {{ background: var(--callout-blocked-bg); border-color: var(--callout-blocked-bd); }}
.callout-mismatch {{ background: var(--callout-mismatch-bg); border-color: var(--callout-mismatch-bd); }}
.callout-info {{ background: var(--callout-info-bg); border-color: var(--callout-info-bd); }}

.callout-title {{
  font-size: 0.84rem;
  font-weight: 650;
  color: var(--ink);
  margin-bottom: 4px;
}}

.callout-blocked .callout-title {{ color: var(--st-blocked-fg); }}
.callout-mismatch .callout-title {{ color: var(--st-mismatch-fg); }}
.callout-text {{ margin: 0; font-size: 0.83rem; color: var(--ink-2); max-width: 72ch; }}

.compare-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr));
  gap: 8px;
  margin: 8px 0;
}}

.compare-col {{
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--surface);
  border: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 4px;
}}

.compare-col code {{ overflow-wrap: anywhere; color: var(--ink); font-size: 0.76rem; }}

.split-notes {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 240px), 1fr));
  gap: 10px;
}}

.split-item {{
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--surface-sub);
  border: 1px solid var(--border);
}}

.split-head {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 4px;
  font-size: 0.82rem;
}}

.muted-sm {{ margin: 0; font-size: 0.8rem; color: var(--muted); }}
.footnote {{ margin: 0; font-size: 0.78rem; color: var(--muted); }}

.mini-pill {{
  display: inline-block;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 0.71rem;
  font-weight: 600;
  white-space: nowrap;
}}

.mini-ok {{ color: var(--st-ready-fg); background: var(--st-ready-bg); }}
.mini-warn {{ color: var(--st-pending-fg); background: var(--st-pending-bg); }}
.mini-mismatch {{ color: var(--st-mismatch-fg); background: var(--st-mismatch-bg); }}
.mini-muted {{ color: var(--muted); background: var(--surface); border: 1px solid var(--border); }}

/* Table */
.table-wrap {{
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: 9px;
}}

.client-table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 0.81rem;
}}

.client-table th, .client-table td {{
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
}}

.client-table tr:last-child td {{ border-bottom: 0; }}
.client-table th {{ background: var(--surface-sub); color: var(--muted); font-weight: 600; font-size: 0.74rem; }}

/* Walkthrough */
.walkthrough-list {{
  list-style: none;
  margin: 0;
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--st-ready-bg);
  border: 1px solid var(--st-ready-bd);
  display: flex;
  flex-direction: column;
  gap: 6px;
}}

.walkthrough-item {{
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 0.82rem;
  font-weight: 550;
  color: var(--st-ready-fg);
}}

/* Advanced disclosure */
.advanced-disclosure {{
  border: 1px solid var(--border);
  border-radius: 9px;
  background: var(--surface-sub);
}}

.advanced-summary {{
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 9px 12px;
  font-size: 0.81rem;
  font-weight: 600;
  color: var(--muted);
  cursor: pointer;
  list-style: none;
}}

.advanced-summary::-webkit-details-marker {{ display: none; }}
.advanced-summary svg {{ transition: transform 150ms ease; flex: none; }}
.advanced-disclosure[open] .advanced-summary svg {{ transform: rotate(90deg); }}
.advanced-body {{ padding: 0 12px 12px; border-top: 1px solid var(--border); padding-top: 10px; }}

/* Card footer & buttons */
.task-foot {{
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}}

.task-actions {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}

.btn {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 7px 13px;
  border-radius: 8px;
  border: 1px solid transparent;
  font: inherit;
  font-size: 0.82rem;
  font-weight: 600;
  cursor: pointer;
  transition: background 150ms ease, border-color 150ms ease, color 150ms ease, opacity 150ms ease;
}}

.btn-primary {{
  background: var(--accent);
  color: var(--accent-ink);
}}

.btn-primary:hover:not(:disabled) {{ background: var(--accent-hover); }}

.btn-secondary {{
  background: var(--surface);
  border-color: var(--border-strong);
  color: var(--ink);
}}

.btn-secondary:hover:not(:disabled) {{ background: var(--surface-sub); }}

.btn-secondary.highlight-recheck {{
  border-color: var(--accent);
  color: var(--accent);
  background: var(--accent-soft);
}}

.inline-code {{
  padding: 1px 5px;
  border-radius: 5px;
  background: var(--surface);
  border: 1px solid var(--border);
  font-size: 0.78rem;
  color: var(--ink);
}}

.btn:disabled, .btn-disabled {{
  opacity: 0.82;
  cursor: not-allowed;
  background: var(--surface-sub);
  border: 1px dashed var(--border-strong);
  color: var(--muted);
}}

.btn-ghost {{
  padding: 4px 8px;
  border-radius: 6px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--muted);
  font: inherit;
  font-size: 0.78rem;
  font-weight: 550;
  cursor: pointer;
}}

.btn-ghost:hover {{ background: var(--surface-sub); color: var(--ink); }}

.btn-inline {{
  padding: 3px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink-2);
  font: inherit;
  font-size: 0.73rem;
  font-weight: 550;
  cursor: pointer;
  flex: none;
}}

.btn-inline:hover {{ border-color: var(--border-strong); color: var(--ink); }}

.cli-chip {{
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 4px 6px 4px 10px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-sub);
  max-width: 100%;
}}

.cli-chip code {{
  color: var(--muted);
  font-size: 0.75rem;
  overflow-wrap: anywhere;
}}

/* Protocol legend */
.legend-box {{
  margin-top: 22px;
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--surface);
}}

.legend-grid {{
  padding: 14px 16px;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr));
  gap: 10px;
  border-top: 1px solid var(--border);
}}

.legend-item {{ display: flex; flex-direction: column; align-items: flex-start; gap: 4px; }}
.legend-desc {{ font-size: 0.77rem; color: var(--muted); }}

@media (max-width: 960px) {{
  .shell {{ grid-template-columns: minmax(0,1fr); padding: 12px 4% 44px; gap: 12px; }}
  .topbar,aside {{ position: static; max-height: none; overflow: visible; }}
  .topbar-inner {{ padding-inline: 4%; gap: 8px; }}
  .rail {{ border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
  .rail summary {{ color: var(--accent); padding-inline: 0; }}
  .task-card {{ scroll-margin-top: 12px; }}
}}
@media (max-width: 740px) {{
  h1 {{ font-size: 1.45rem; }}
  .shell {{ gap: 8px; padding-top: 6px; }}
  .lead {{ margin-bottom: 8px; font-size: .87rem; }}
  .readiness {{ padding-block: 6px; gap: 2px; margin-bottom: 8px; }}
  .main-head {{ margin-bottom: 10px; }}
  .task-head {{ margin-bottom: 7px; }}
  .task-why {{ font-size: .84rem; margin-bottom: 8px; }}
  .task-foot {{ margin-top: 8px; padding-top: 8px; }}
  .topbar-inner {{ padding-block: 8px; }}
  .meta-strip {{ gap: 4px; padding-block: 7px; }}
  .task-card {{ padding: 14px; }}
  .task-head,.code-line-boxed,.split-head {{ flex-wrap: wrap; gap: 6px; }}
  .task-head-right,.topbar-controls {{ width: 100%; justify-content: space-between; }}
  .task-title-group {{ gap: 8px; }}
  .filters {{ gap: 3px; }}
  .filter-pill {{ padding: 8px; font-size: .78rem; }}
  .theme-btn,.btn-ghost,.btn-inline {{ min-height: 32px; }}
  .task-head-right {{ flex-wrap: wrap; }}
  .meta-strip {{ grid-template-columns: 1fr; }}
  .meta-cell {{ flex-direction: row; gap: 12px; justify-content: space-between; }}
  .meta-val {{ text-align: right; }}
  .task-details,.task-why,.task-title-text,.btn {{ overflow-wrap: anywhere; min-width: 0; }}
  .task-actions,.cli-chip {{ max-width: 100%; }}
  .cli-chip {{ justify-content: space-between; width: 100%; }}
  .loopback-chip {{ margin: 0; }}
}}
@media (prefers-reduced-motion: reduce) {{
  * {{ transition: none !important; }}
}}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <span class="brand-mark">{_BRAND_SVG}</span>
      <span>Agent Autofill</span>
      <span class="brand-sep" aria-hidden="true">/</span>
      <span class="brand-sub">Setup Workbench</span>
      <span class="loopback-chip">{_SHIELD_SVG} Loopback · Value-free</span>
    </div>
    <div class="topbar-controls">
      <button type="button" class="btn btn-secondary" id="recheck-all-btn" data-action="recheck">
        {_REFRESH_SVG} <span>Recheck</span>
      </button>
      <div class="theme-switch" role="group" aria-label="Color theme">
        <button type="button" class="theme-btn" data-theme-choice="system" aria-pressed="{"true" if initial_theme == "system" else "false"}">Auto</button>
        <button type="button" class="theme-btn" data-theme-choice="light" aria-pressed="{"true" if initial_theme == "light" else "false"}">{_SUN_SVG} Light</button>
        <button type="button" class="theme-btn" data-theme-choice="dark" aria-pressed="{"true" if initial_theme == "dark" else "false"}">{_MOON_SVG} Dark</button>
      </div>
    </div>
  </div>
</header>

<div class="shell">
  <aside>
    <details class="rail" open>
      <summary>Task-First Checklist</summary>
      <nav class="rail-nav" id="rail-nav" aria-label="Setup tasks">{rail_items}</nav>

      <section class="rail-panel">
        <h2 class="rail-heading">Scope Guarantees</h2>
        <ul class="scope-list">
          <li><span class="scope-icon">{_SLASH_SVG}</span><span><strong>No default Full Disk Access</strong> — Messages defaults to zero-FDA AX.</span></li>
          <li><span class="scope-icon">{_SLASH_SVG}</span><span><strong>No Apple Mail</strong> — Gmail OAuth, IMAP, and Thunderbird only.</span></li>
          <li><span class="scope-icon">{_SLASH_SVG}</span><span><strong>No macOS Contacts</strong> — manual entry or reviewed Chrome import.</span></li>
          <li><span class="scope-icon">{_SLASH_SVG}</span><span><strong>No default Touch ID</strong> — unsigned CLI; optional step-up in native phase.</span></li>
        </ul>
      </section>

      <section class="rail-panel">
        <h2 class="rail-heading">Active Runtime</h2>
        <div class="runtime-meta">
          <span>Process: <span class="runtime-tag">{escape(active_runtime)}</span></span>
          <code class="mono" title="{escape(active_exe)}">{escape(active_exe or "unresolved")}</code>
        </div>
      </section>
    </details>
  </aside>

  <main>
    <div class="main-head">
      <h1>Configure only what your first task needs</h1>
      <p class="lead">Status checks never trigger macOS dialogs automatically. Trigger one action when ready, or skip any optional task without blocking your workflow.</p>
      <div class="readiness">
        <div class="summary-counts" id="summary-counts" aria-label="Task readiness counts">
          <span><span class="cnt cnt-ready" id="cnt-ready">{ready_count}</span> ready</span>
          <span><span class="cnt cnt-attn" id="cnt-attn">{attention_count}</span> attention</span>
          <span><span class="cnt cnt-blocked" id="cnt-blocked">{blocked_count}</span> blocked</span>
        </div>
        <div class="live-banner" id="live-status" aria-live="polite">Non-interactive check ready · 0 prompts triggered</div>
      </div>
      <div class="toolbar-row">
        <div class="filters" role="group" aria-label="Filter setup tasks">
          <button type="button" class="filter-pill" data-filter="all" aria-pressed="true">All tasks</button>
          <button type="button" class="filter-pill" data-filter="zero-permission" aria-pressed="false">0-Permission Demo</button>
          <button type="button" class="filter-pill" data-filter="vault" aria-pressed="false">Vault &amp; Chrome</button>
          <button type="button" class="filter-pill" data-filter="messaging" aria-pressed="false">Messages &amp; Mail</button>
          <button type="button" class="filter-pill" data-filter="mcp" aria-pressed="false">MCP &amp; Bridge</button>
        </div>
      </div>
    </div>

    <div class="task-list" id="task-list">{cards_html}</div>

    <details class="legend-box">
      <summary class="advanced-summary">{_CHEVRON_SVG}<span>10-State Permission Protocol Reference</span></summary>
      <div class="legend-grid">{legend_rows}</div>
    </details>
  </main>
</div>

<script id="setup-initial-state" type="application/json">{embedded_state}</script>
<script id="setup-meta" type="application/json">{embedded_meta}</script>
<script nonce="{escape(nonce)}">
(() => {{
  const meta = JSON.parse(document.getElementById("setup-meta").textContent || "{{}}");
  const token = meta.token || "";
  let state = JSON.parse(document.getElementById("setup-initial-state").textContent || "{{}}");
  const BACKOFF_MS = [1000, 1000, 2000, 2000, 4000, 4000, 4000, 4000, 4000, 4000];
  let pollTimer = null;
  let pollIndex = 0;
  let pollDeadline = 0;

  const rail = document.querySelector(".rail");
  rail.open = !window.matchMedia("(max-width: 960px)").matches;
  document.querySelectorAll("[data-rail-task]").forEach((link) => {{
    link.addEventListener("click", () => {{
      if (document.getElementById("task-" + link.dataset.railTask).classList.contains("is-hidden")) {{
        document.querySelector('[data-filter="all"]').click();
      }}
    }});
  }});

  const liveEl = document.getElementById("live-status");
  const recheckBtn = document.getElementById("recheck-all-btn");

  function setStatus(text, isPending = false) {{
    if (!liveEl) return;
    liveEl.textContent = text;
    liveEl.classList.toggle("is-pending", isPending);
  }}

  function applyTheme(choice, persist = true) {{
    const root = document.documentElement;
    if (choice === "light" || choice === "dark") {{
      root.setAttribute("data-theme", choice);
    }} else {{
      root.removeAttribute("data-theme");
      choice = "system";
    }}
    if (persist) {{
      try {{ localStorage.setItem("autofill-setup-theme", choice); }} catch (_e) {{}}
    }}
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {{
      btn.setAttribute("aria-pressed", String(btn.dataset.themeChoice === choice));
    }});
  }}

  const urlTheme = new URLSearchParams(window.location.search).get("theme");
  let savedTheme = null;
  try {{ savedTheme = localStorage.getItem("autofill-setup-theme"); }} catch (_e) {{}}
  applyTheme(urlTheme || meta.initialTheme || savedTheme || "system", false);

  document.querySelectorAll("[data-theme-choice]").forEach((btn) => {{
    btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice || "system", true));
  }});

  document.querySelectorAll("[data-filter]").forEach((pill) => {{
    pill.addEventListener("click", () => {{
      const filter = pill.dataset.filter || "all";
      document.querySelectorAll("[data-filter]").forEach((p) => {{
        p.setAttribute("aria-pressed", String(p === pill));
      }});
      document.querySelectorAll(".task-card").forEach((card) => {{
        const visible = filter === "all" || card.dataset.category === filter;
        card.classList.toggle("is-hidden", !visible);
      }});
    }});
  }});

  function stopBoundedPolling(timedOut = false) {{
    if (pollTimer !== null) {{
      clearTimeout(pollTimer);
      pollTimer = null;
    }}
    pollIndex = 0;
    pollDeadline = 0;
    if (timedOut && recheckBtn) {{
      recheckBtn.classList.add("highlight-recheck");
      setStatus("30s refresh window finished. Click Recheck after completing system approval.", false);
    }}
  }}

  function startBoundedPolling() {{
    stopBoundedPolling(false);
    pollDeadline = Date.now() + 30000;
    pollIndex = 0;
    const tick = async () => {{
      if (!state.has_pending) {{
        stopBoundedPolling(false);
        return;
      }}
      if (Date.now() >= pollDeadline || pollIndex >= BACKOFF_MS.length) {{
        stopBoundedPolling(true);
        return;
      }}
      const remaining = Math.max(1, Math.ceil((pollDeadline - Date.now()) / 1000));
      setStatus(`Waiting for system approval · bounded recheck (${{remaining}}s left)`, true);
      await fetchStatus(false);
      if (!state.has_pending) {{
        stopBoundedPolling(false);
        setStatus("Permission state updated.", false);
        return;
      }}
      const delay = BACKOFF_MS[pollIndex++];
      if (Date.now() + delay > pollDeadline) {{
        stopBoundedPolling(true);
        return;
      }}
      pollTimer = setTimeout(tick, delay);
    }};
    pollTimer = setTimeout(tick, BACKOFF_MS[pollIndex++]);
  }}

  function syncSummary(nextState) {{
    state = nextState;
    const c = state.counts || {{}};
    const r = document.getElementById("cnt-ready");
    const a = document.getElementById("cnt-attn");
    const b = document.getElementById("cnt-blocked");
    if (r) r.textContent = String(c.ready ?? 0);
    if (a) a.textContent = String(c.needs_action ?? 0);
    if (b) b.textContent = String(c.blocked ?? 0);
    if (state.has_pending && pollTimer === null) {{
      startBoundedPolling();
    }} else if (!state.has_pending) {{
      stopBoundedPolling(false);
    }}
  }}

  async function fetchStatus(announce = true) {{
    try {{
      const res = await fetch("/setup/status", {{
        headers: {{ "X-Inbox-Token": token }},
        credentials: "same-origin",
      }});
      if (!res.ok) return;
      const data = await res.json();
      syncSummary(data);
      if (announce) {{
        setStatus("Rechecked without prompts · reloading view", false);
        window.location.reload();
      }}
    }} catch (_e) {{
      if (announce) setStatus("Local setup server unreachable.", false);
    }}
  }}

  async function runAction(action, taskId) {{
    if (recheckBtn) recheckBtn.classList.remove("highlight-recheck");
    setStatus(`Running ${{action.replace(/_/g, " ")}}...`, false);
    try {{
      const res = await fetch("/setup/action", {{
        method: "POST",
        headers: {{
          "Content-Type": "application/json",
          "X-Inbox-Token": token,
        }},
        credentials: "same-origin",
        body: JSON.stringify({{ action, task: taskId || null }}),
      }});
      const data = await res.json().catch(() => ({{}}));
      if (!res.ok) {{
        setStatus(data.error || `Action refused (HTTP ${{res.status}})`, false);
        return;
      }}
      if (data.snapshot) syncSummary(data.snapshot);
      if (data.message) setStatus(data.message, Boolean(data.snapshot && data.snapshot.has_pending));
      window.location.reload();
    }} catch (_e) {{
      setStatus("Could not reach local setup server.", false);
    }}
  }}

  document.addEventListener("click", (event) => {{
    const target = event.target.closest("button");
    if (!target) return;
    if (target.dataset.copy !== undefined) {{
      const text = target.dataset.copy;
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(text).then(() => {{
          const orig = target.textContent;
          target.textContent = "Copied";
          setTimeout(() => {{ target.textContent = orig; }}, 1400);
        }}).catch(() => {{}});
      }}
      return;
    }}
    if (target.dataset.action && !target.disabled) {{
      runAction(target.dataset.action, target.dataset.task || "");
    }}
  }});

  document.addEventListener("visibilitychange", () => {{
    if (document.visibilityState === "visible" && state.has_pending) {{
      fetchStatus(true);
    }}
  }});

  if (state.has_pending) {{
    startBoundedPolling();
  }}
}})();
</script>
</body>
</html>"""
