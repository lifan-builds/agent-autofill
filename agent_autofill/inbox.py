# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Small loopback-only review surface for the broker.

The first view is deliberately a value-free overview. It answers what is
stored and what needs attention without making the operator read raw grant or
audit JSON. Full metadata remains available in collapsed advanced sections
for troubleshooting.
"""

from __future__ import annotations

import json
import secrets
import socket
import time
from collections.abc import Callable
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socket import AF_INET, AF_INET6
from typing import Any
from urllib.parse import parse_qs

from .form_policy import get_form_submission_policy
from .permissions import build_setup_tasks_snapshot
from .service import Broker
from .setup_ui import build_setup_html
from .status import _grant_attention, _source_statuses

_VALID_SETUP_TASKS = frozenset({"demo", "vault", "browser", "messages", "mail", "mcp"})
_MAX_ACTION_BODY_BYTES = 16_384
_LINGER_CLOSE_TIMEOUT_SECONDS = 1.0
_MAX_LINGER_DRAIN_BYTES = 65_536


def _drain_after_shutdown(
    sock: socket.socket,
    *,
    timeout: float = _LINGER_CLOSE_TIMEOUT_SECONDS,
    max_bytes: int = _MAX_LINGER_DRAIN_BYTES,
) -> int:
    """Drain unread request bytes after SHUT_WR until peer FIN, byte cap, or timeout.

    Implements RFC 9112 section 9.6 lingering close so early error responses on
    body-bearing requests do not trigger TCP RST (WinError 10053) on Windows.
    """
    deadline = time.monotonic() + timeout
    drained = 0
    try:
        while drained < max_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            chunk = sock.recv(min(4096, max_bytes - drained))
            if not chunk:
                break
            drained += len(chunk)
    except OSError:
        pass
    return drained


def _grant_counts(grants: list[dict]) -> dict[str, int]:
    counts = _grant_attention(grants)
    expired = counts["expired"] + counts["invalid_expiry"]
    return {
        "active": len(grants) - counts["revoked"] - expired,
        "revoked": counts["revoked"],
        "expired": expired,
        "expiring_24h": counts["expiring_24h"],
    }


def _source_overview(broker: Broker, sources: list[dict]) -> list[dict[str, str]]:
    return [
        {
            "label": str(src.get("label") or st["kind"].title()),
            "kind": st["kind"],
            "status": st["status"].replace("-", " "),
            "detail": (
                f"{st['summary']}; {st['next_action'][0].lower()}{st['next_action'][1:]}"
                if st["next_action"] and st["status"] != "ready"
                else st["summary"]
            ),
        }
        for src, st in zip(sources, _source_statuses(broker), strict=False)
    ]


def _attention_items(
    source_overview: list[dict[str, str]],
    agents: list[dict],
) -> list[str]:
    attention: list[str] = []
    for source in source_overview:
        if source["status"] == "needs attention":
            attention.append(f"{source['label']}: {source['detail']}.")
    if not any(not agent.get("revoked") for agent in agents):
        attention.append("No agent identity is configured. Create one before pairing a consumer.")
    return attention


def build_html(broker: Broker) -> str:
    """Render the metadata-only Agent Inbox page."""

    sources = list(broker.sources.values())
    profile_fields = broker.list_profile_fields()
    profile_groups = broker.list_profile_groups()
    credentials = broker.list_credentials()
    financial_records = broker.list_financial_records()
    record_counts = {
        "Sources": len(sources),
        "Profile fields": broker.store.count("profile"),
        "Context records": broker.store.count("context"),
        "Credentials": broker.store.count("credential"),
        "Financial records": broker.store.count("financial"),
    }
    from .context_memory import ContextMemory

    context_memory = ContextMemory(broker)
    context_rows = [
        {"kind": row["kind"], "revision": row["revision"],
         "fields": len(row["field_ids"]),
         "status": "Current evidence" if context_memory._fresh(row) else "Review changed evidence"}
        for row in context_memory._rows()
    ]
    context_counts = {kind: sum(row["kind"] == kind for row in context_rows)
                      for kind in ("bundle", "document", "preference", "observation")}
    context_review_count = sum(row["status"] == "Review changed evidence" for row in context_rows)
    agents = broker.list_agents()
    grants = broker.list_grants()
    recent_audit = broker.store.audits()[-50:]
    submission_policy = get_form_submission_policy(broker)
    source_overview = _source_overview(broker, sources)
    grant_counts = _grant_counts(grants)
    attention = _attention_items(source_overview, agents)
    summary = {
        "record_counts": record_counts,
        "metadata_preview_limit": 100,
        "sources": sources,
        "profile_fields": profile_fields,
        "profile_groups": profile_groups,
        "context_counts": context_counts,
        "credentials": credentials,
        "financial_records": financial_records,
        "agents": agents,
        "grants": grants,
        "recent_audit": recent_audit,
        "form_submission": submission_policy.to_dict(),
    }

    def cell(value: object) -> str:
        if isinstance(value, (dict, list, tuple)):
            value = json.dumps(value, sort_keys=True, default=str)
        return escape(str(value))

    def table(title: str, rows: list[dict], columns: tuple[str, ...]) -> str:
        total = record_counts.get(title, len(rows))
        heading = f"<h3>{escape(title)} <small>{total}</small></h3>"
        if total > len(rows):
            heading += (
                f'<p class="muted">Showing {len(rows)} of {total}. '
                'Use the CLI list command with <code>--offset 100</code> '
                'to continue; this page is a preview.</p>'
            )
        if not rows:
            return f"<section>{heading}<p class=empty>None configured.</p></section>"
        headers = "".join(f"<th>{escape(column)}</th>" for column in columns)
        body = "".join(
            "<tr>"
            + "".join(f"<td>{cell(row.get(column, ''))}</td>" for column in columns)
            + "</tr>"
            for row in rows
        )
        return (
            f'<section>{heading}<div class="scroll" role="region" aria-label="{escape(title)}" tabindex="0"><table><thead><tr>{headers}'
            f"</tr></thead><tbody>{body}</tbody></table></div></section>"
        )

    def list_items(items: list[str]) -> str:
        if not items:
            return '<p class=empty>Nothing needs attention.</p>'
        return "<ul>" + "".join(f"<li>{escape(item)}</li>" for item in items) + "</ul>"

    def overview_card(
        title: str,
        count: int,
        detail: str,
        items: list[str] | None = None,
    ) -> str:
        """Render a compact, value-free card for the first dashboard view."""

        content = f'<strong class="card-count">{count}</strong><p>{escape(detail)}</p>'
        if items:
            content += '<ul class="compact">' + "".join(
                f"<li>{escape(item)}</li>" for item in items[:3]
            ) + "</ul>"
        return (
            f'<section class="overview-card" aria-label="{escape(title)}">'
            f'<h3>{escape(title)}</h3>{content}</section>'
        )

    source_lines = [f"{item['label']} — {item['status']}" for item in source_overview]
    profile_lines = [
        f"{', '.join(item.get('field_types', [])[:2]) or 'Profile group'} · {item.get('field_count', 0)} fields"
        for item in profile_groups
    ]
    field_lines = [
        f"{item.get('display_name', item.get('field_id', 'Profile field'))} · {item.get('category', 'custom')}"
        for item in profile_fields
    ]
    credential_lines = [
        f"{item.get('name', 'Credential')} · {item.get('username', '')}"
        for item in credentials
    ]
    financial_lines = [
        f"{item.get('display_name', 'Financial record')} · {item.get('kind', 'record')}"
        for item in financial_records
    ]
    agent_lines = [
        f"{item.get('agent_id', 'Agent')} · {'revoked' if item.get('revoked') else item.get('access_mode', 'configured')}"
        for item in agents
    ]
    raw = escape(json.dumps(summary, indent=2, default=str))
    cards = "".join(
        (
            overview_card("Sources", len(sources), "Local sources", source_lines),
            overview_card(
                "Profile groups", len(profile_groups), "Saved identity and address groups", profile_lines
            ),
            overview_card("Profile fields", record_counts["Profile fields"], "Saved profile metadata", field_lines),
            overview_card("Credentials", record_counts["Credentials"], "Website credential metadata", credential_lines),
            overview_card(
                "Financial metadata", record_counts["Financial records"], "Payment and financial record metadata", financial_lines
            ),
            overview_card("Agents", len(agents), "Configured local consumers", agent_lines),
            overview_card(
                "Expiring grants",
                grant_counts["expiring_24h"],
                f"{grant_counts['active']} active · {grant_counts['revoked']} revoked · {grant_counts['expired']} expired",
            ),
            overview_card("Recent activity", len(recent_audit), "Recent redacted audit events"),
        )
    )
    return (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        "<meta name=viewport content=width=device-width,initial-scale=1>"
        "<title>Agent Inbox · Local vault</title>"
        """<style>
        :root {
          color-scheme: light;
          --ink: #132d3e;
          --muted: #506574;
          --line: #d1dddf;
          --accent: #006859;
          --gutter: max(4%, (100% - 1120px) / 2);
          scroll-padding-top: 16px;
        }
        * { box-sizing: border-box; }
        body { margin: 0; background: #f3f7f7; color: var(--ink); font: 15px/1.5 system-ui,sans-serif; overflow-wrap: anywhere; }
        ::selection { background: #b2eddd; color: var(--ink); }
        :focus-visible { outline: 3px solid #1672cb; outline-offset: 3px; }
        header,nav,.section-kicker,.inventory-title,.total,.brand,.hero-tags,.steps,.step { display: flex; align-items: center; flex-wrap: wrap; gap: 12px; }
        header,nav,.section-kicker,.inventory-title { justify-content: space-between; }
        header { background: var(--ink); color: white; padding: 14px var(--gutter); font-weight: 600; }
        .brand { gap: 8px; }
        .mark,.trust { color: #9eefd9; }
        .trust { font-weight: 500; font-size: .875rem; }
        main { margin: 24px var(--gutter) 64px; }
        h1,h2,h3,p,ul { margin: 0; }
        h1 { font-size: 2rem; line-height: 1.15; letter-spacing: -.035em; }
        h2 { font-size: 1.2rem; letter-spacing: -.02em; }
        h3 { font-size: .95rem; }
        a,summary { color: var(--accent); font-weight: 600; text-underline-offset: 4px; }
        a:hover,summary:hover { text-decoration: underline; text-decoration-thickness: 2px; }
        .subtitle,.muted,.empty,.compact,.section-kicker p,.steps span { color: var(--muted); }
        .subtitle { margin-top: 8px; }
        .overview { display: grid; grid-template-columns: 1.3fr 1fr; gap: 24px; margin-block: 22px; }
        .overview section { min-width: 0; }
        .attention { padding: 16px 20px; border-radius: 9px; background: #fff1d8; color: #6d4009; }
        .attention:has(.empty) { background: #def3ec; color: var(--accent); }
        .attention ul { padding-left: 20px; }
        .attention li,.attention .empty { margin-top: 6px; }
        .privacy { font-size: .875rem; color: var(--muted); align-self: center; }
        .privacy h2 { color: var(--ink); }
        .privacy p { margin-block: 6px; }
        .hero-tags { gap: 6px 14px; }
        .tag { font-size: .8rem; color: var(--accent); font-weight: 600; }
        nav { margin-bottom: 24px; padding-block: 10px; border-block: 1px solid var(--line); gap: 12px 24px; }
        nav a { text-decoration: none; font-size: .9rem; padding-block: 5px; }
        nav a:last-child { margin-left: auto; }
        .inventory-title { margin: 0 0 12px; gap: 6px; }
        .section-kicker { gap: 4px 14px; }
        .section-kicker p { font-size: .86rem; }
        .total { gap: 6px; font-size: .8rem; color: var(--muted); }
        .total strong { font-variant-numeric: tabular-nums; font-size: 1.2rem; color: var(--accent); }
        .cards { background: white; border-radius: 10px; border: 1px solid var(--line); }
        .overview-card {
          display: grid;
          grid-template-columns: 1.1fr 54px 1.6fr 2.5fr;
          padding: 12px 18px;
          gap: 16px;
          align-items: baseline;
        }
        .overview-card + .overview-card { border-top: 1px solid var(--line); }
        .card-count { font: 600 1rem ui-monospace,monospace; text-align: right; color: var(--accent); }
        .overview-card p,.compact { font-size: .85rem; color: var(--muted); }
        .compact { list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 4px 14px; }
        .compact li { overflow-wrap: anywhere; }
        .section-panel,.advanced-title { margin: 26px 0 0; padding-top: 18px; border-top: 1px solid var(--line); }
        .section-panel p { max-width: 78ch; margin-top: 8px; }
        .delivery-options,.matching-flow,.grid { display: grid; gap: 18px; margin-top: 16px; }
        .delivery-options { grid-template-columns: 1fr 1fr; }
        .matching-flow { grid-template-columns: repeat(3,1fr); }
        .delivery-option,.matching-step,.step { font-size: .9rem; }
        .delivery-option p,.matching-step p { margin-bottom: 6px; }
        .steps { margin-top: 22px; align-items: start; }
        .step { flex: 1; align-items: start; flex-wrap: nowrap; }
        .step span { display: block; }
        .step .step-number { color: var(--accent); font-weight: 700; }
        details { margin-top: 12px; background: white; border: 1px solid var(--line); border-radius: 8px; padding: 0 16px; }
        summary { cursor: pointer; padding: 13px 0; }
        details .section-panel { margin: 0 0 16px; }
        .scroll,pre { overflow: auto; scrollbar-color: #8ca1ac #eef3f4; }
        pre { max-height: 26rem; padding: 16px; white-space: pre-wrap; background: #eef3f4; }
        code,pre { font-size: .85rem; }
        code { color: var(--accent); }
        .grid { grid-template-columns: minmax(0,1fr); margin: 4px 0 20px; }
        table { border-collapse: collapse; font-size: .83rem; width: 100%; }
        th,td { padding: 8px; text-align: left; vertical-align: top; border-bottom: 1px solid var(--line); }
        th { background: #edf3f5; white-space: nowrap; }
        td { min-width: 9em; max-width: 32ch; }
        @media (max-width: 850px) {
          .overview,.delivery-options,.matching-flow { grid-template-columns: 1fr; gap: 16px; }
          .overview-card { grid-template-columns: 1fr auto; gap: 2px 8px; padding: 12px 14px; }
          .overview-card p,.compact { grid-column: 1/-1; }
          .steps { flex-direction: column; }
          header { gap: 2px 16px; }
          .trust { font-size: .78rem; }
          .attention { padding: 12px 14px; }
          .overview { margin-block: 14px; }
          main { margin-top: 16px; }
          h1 { font-size: 1.65rem; }
          nav { gap: 6px 14px; margin-bottom: 16px; }
          nav a:last-child { margin-left: 0; }
        }
        </style></head><body>"""
        '<header><div class="brand"><svg class="mark" width="28" height="28" viewBox="0 0 22 22" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="16" height="16" rx="4"/><path d="M7.5 11.2l2.3 2.3 4.8-5.1"/></svg>'
        'Private local workspace</div><span class="trust">Values stay hidden in this view</span></header>'
        '<main><h1>Agent Inbox</h1>'
        '<p class="subtitle">A read-only dashboard for what is stored and what needs attention. Agent workflows stay in the CLI.</p>'
        '<div class="overview">'
        f'<section class="attention"><h2>Needs attention</h2>{list_items(attention)}</section>'
        '<section class="privacy"><h2>Everything important, at a glance.</h2>'
        '<p>A calmer way to review autofill. Metadata is organized into small, reviewable cards. '
        'Passwords, tokens, card numbers, and one-time codes are intentionally never rendered here. '
        'Use the CLI when an agent needs information.</p>'
        '<div class="hero-tags"><span class="tag">Loopback only</span><span class="tag">Encrypted vault</span>'
        '<span class="tag">CLI is the agent surface</span></div></section></div>'
        '<nav aria-label="Dashboard sections"><a href="#inventory">Stored data</a><a href="#next-task">Next task</a>'
        '<a href="#access">Agent access</a><a href="/">Refresh dashboard</a></nav>'
        '<div id="inventory" class="inventory-title">'
        '<div class="section-kicker"><h2>What is stored</h2><p>Counts and labels only · no secret values</p></div>'
        f'<div class="total">Saved records across your local vault <strong>{sum(record_counts.values())}</strong></div></div>'
        f'<div class="cards">{cards}</div>'
        '<details><summary>How record matching works</summary><section class="section-panel"><div class="section-kicker"><h2>LLM-guided record matching</h2><p>Rank · clarify · remember</p></div><p class="muted">The CLI gives the acting agent a value-free candidate table. It tries the best record, asks one focused question only when meaning is unclear, and remembers choices you explicitly approve for the next form.</p><div class="matching-flow"><div class="matching-step"><strong>1 · Rank</strong><p>Metadata and learned mappings put the strongest record first.</p><span class="tag purple">Value-free table</span></div><div class="matching-step"><strong>2 · Clarify</strong><p>The agent uses page context, then asks the returned question if needed.</p><span class="tag">Human when unclear</span></div><div class="matching-step"><strong>3 · Remember</strong><p>Confirmed choices store only IDs, scope, and outcome.</p><span class="tag green">Improves next time</span></div></div></section></details>'
        '<section class="section-panel" id="context-memory"><h2>Information with context</h2>'
        f'<p>Groups: <strong>{context_counts["bundle"]}</strong> · Supporting notes: <strong>{context_counts["document"]}</strong> · Confirmed preferences: <strong>{context_counts["preference"]}</strong> · Task observations: <strong>{context_counts["observation"]}</strong></p>'
        f'<p>Context records needing review after changed evidence: <strong>{context_review_count}</strong>.</p>'
        '<p>Your agent can organize supporting notes automatically. Changing facts, identity relationships or defaults needs your confirmation. A one-time choice stays one-time.</p>'
        '<p>Ask your agent: “Show the address groups relevant to this delivery.” It checks access before showing context and asks when meaning is unclear. Changed evidence retires old notes until reviewed. Note bodies stay off this metadata dashboard.</p></section>'
        '<section class="section-panel" id="next-task"><h2>Choose your next task</h2><p>Use a saved address: <code>agent-autofill doctor --task profile</code>. Fill a login: <code>agent-autofill doctor --task login</code>. Check email: <code>agent-autofill doctor --task email</code>.</p><p>Start with one field or account. Mail, Messages, and financial records are optional. Try <code>agent-autofill demo</code> for a synthetic read, handoff, and revocation walkthrough.</p></section>'
        '<section class="section-panel" id="access"><h2>Who can access what?</h2><p><strong>trusted-local-read</strong> means ongoing read access until revoked. It is broader than approval for one task. <strong>grant-required</strong> means only operations covered by a matching active grant. Review each agent and its grants below.</p><p>Stop future reads with <code>agent-autofill revoke-agent AGENT_ID</code>. This does not log out website sessions or recall information already delivered. Expired grants and revoked agents are history, not setup failures.</p></section>'
        '<section class="section-panel"><div class="section-kicker"><h2>Agent workflow</h2><p>This dashboard explains policy; the CLI performs the information work.</p></div><div class="delivery-options">'
        '<div class="delivery-option"><strong>Direct CLI delivery</strong><p>The authenticated acting agent requests approved fields through the CLI/MCP path. It owns navigation, submission, and any follow-up verification.</p><span class="tag">Agent sees approved fields</span></div>'
        '<div class="delivery-option extension"><strong>Optional bridge delivery</strong><p>The CLI can request a one-time, origin-bound handle for the local extension bridge. The password stays out of agent input.</p><span class="tag green">Transport helper only</span></div>'
        '</div><div class="steps"><div class="step"><span class="step-number">1</span><div><strong>Review here</strong><span>Check stored metadata and attention items.</span></div></div><div class="step"><span class="step-number">2</span><div><strong>Use the CLI</strong><span>Match, grant, and request the exact information.</span></div></div><div class="step"><span class="step-number">3</span><div><strong>Act elsewhere</strong><span>The acting agent decides what happens next.</span></div></div></div></section>'
        f'<section class="section-panel boundary"><h2>Consent and verification boundary</h2><p class="muted">The exact-origin and purpose grant preview is the consent gate. The extension handle is a scoped, one-time verification handoff, not a reusable link or proof that the site accepted anything. The broker does not navigate, submit, or verify the result after delivery; the acting agent owns browser submission and must obtain a fresh confirmation immediately before clicking. Financial information always requires it. Current policy: <strong>{escape(submission_policy.confirmation)}</strong>.</p></section>'
        '<h2 class="advanced-title">Advanced details</h2>'
        "<details><summary>Metadata tables</summary><div class=grid>"
        + table("Sources", sources, ("source_id", "kind", "label"))
        + table("Context records", context_rows[:100], ("kind", "revision", "fields", "status"))
        + table("Agents", agents, ("agent_id", "created_at", "access_mode", "revoked"))
        + table(
            "Grants",
            grants,
            (
                "agent_id",
                "operation",
                "resource_scope",
                "target_origin",
                "purpose",
                "expires_at",
                "revoked",
            ),
        )
        + table(
            "Profile groups",
            profile_groups,
            ("group_id", "source", "source_profile_id", "field_count", "field_types"),
        )
        + table(
            "Profile fields",
            profile_fields,
            (
                "field_id",
                "category",
                "display_name",
                "sensitivity",
                "allowed_origins",
                "allowed_purposes",
                "updated_at",
            ),
        )
        + table(
            "Credentials",
            credentials,
            ("credential_id", "name", "origin", "username", "provenance"),
        )
        + table(
            "Financial records",
            financial_records,
            ("record_id", "kind", "display_name", "field_ids", "matching_hints"),
        )
        + "</div></details>"
        "<details><summary>Recent audit metadata</summary><pre>"
        + escape(json.dumps(recent_audit, indent=2, default=str))
        + "</pre></details>"
        "<details><summary>Machine-readable metadata</summary><pre>"
        + raw
        + "</pre></details>"
        "</main></body></html>"
    )


def make_server(
    broker: Broker | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    db_path: str | Path | None = None,
    home: Path | None = None,
    setup_provider: Callable[
        [set[str], set[str], dict[str, Any] | None], dict[str, Any]
    ]
    | None = None,
    action_handler: Callable[
        [str, str | None, dict[str, Any]], tuple[int, dict[str, Any]]
    ]
    | None = None,
) -> tuple[HTTPServer, str]:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("inbox-web only permits loopback hosts")
    capability = secrets.token_urlsafe(32)
    skipped_tasks: set[str] = set()
    pending_tasks: set[str] = set()
    demo_state: dict[str, Any] = {"result": None}

    def _current_setup_snapshot() -> dict[str, Any]:
        if setup_provider is not None:
            snapshot = setup_provider(set(skipped_tasks), set(pending_tasks), demo_state["result"])
        else:
            snapshot = build_setup_tasks_snapshot(
                db_path=db_path,
                broker=broker,
                home=home,
                skipped_tasks=skipped_tasks,
                pending_tasks=pending_tasks,
                demo_result=demo_state["result"],
            )
        # Clear pending tasks that have already converged to terminal states.
        for task in snapshot.get("tasks", []):
            tid = task.get("id")
            if tid in pending_tasks and task.get("state") in {
                "ready",
                "blocked_os_auth",
                "unsupported",
                "not_needed",
            }:
                pending_tasks.discard(str(tid))
        return snapshot

    class Server(HTTPServer):
        address_family = AF_INET6 if host == "::1" else AF_INET

        def shutdown_request(self, request: socket.socket | tuple[bytes, socket.socket]) -> None:
            sock = request[1] if isinstance(request, tuple) else request
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            else:
                _drain_after_shutdown(sock)
            self.close_request(request)

    class Handler(BaseHTTPRequestHandler):
        _csp_override: str | None = None

        def _valid_host(self) -> bool:
            hosts = self.headers.get_all("Host", [])
            return len(hosts) == 1 and hosts[0] in allowed_hosts

        def _valid_token(self, query: str = "", *, header_only: bool = False) -> bool:
            header_tok = self.headers.get("X-Inbox-Token") or ""
            token = header_tok if header_only else (header_tok or parse_qs(query).get("token", [""])[0])
            return bool(token) and secrets.compare_digest(token.encode(), capability.encode())

        def _valid_csrf(self) -> bool:
            origin = self.headers.get("Origin")
            if origin is not None:
                expected_origins = {f"http://{h}" for h in allowed_hosts}
                if origin not in expected_origins:
                    return False
            sec_fetch_site = self.headers.get("Sec-Fetch-Site")
            if sec_fetch_site is not None and sec_fetch_site not in {"same-origin", "none"}:
                return False
            return True

        def _send_json(self, status_code: int, payload_obj: dict[str, Any]) -> None:
            self._csp_override = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
            payload = json.dumps(payload_obj, sort_keys=True, default=str).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            self._csp_override = None
            if not self._valid_host():
                self.send_error(403)
                return
            path, _, query = self.path.partition("?")
            if not self._valid_token(query):
                self.send_error(403)
                return
            if path == "/":
                if broker is None:
                    params = parse_qs(query)
                    theme = params.get("theme", ["system"])[0]
                    nonce = secrets.token_urlsafe(18)
                    self._csp_override = (
                        f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
                        "connect-src 'self'; img-src 'none'; frame-ancestors 'none'; "
                        "base-uri 'none'; form-action 'none'"
                    )
                    payload = build_setup_html(
                        _current_setup_snapshot(),
                        capability=capability,
                        nonce=nonce,
                        initial_theme=theme if theme in {"light", "dark"} else "system",
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                payload = build_html(broker).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
                return
            if path == "/setup":
                params = parse_qs(query)
                theme = params.get("theme", ["system"])[0]
                nonce = secrets.token_urlsafe(18)
                self._csp_override = (
                    f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
                    "connect-src 'self'; img-src 'none'; frame-ancestors 'none'; "
                    "base-uri 'none'; form-action 'none'"
                )
                payload = build_setup_html(
                    _current_setup_snapshot(),
                    capability=capability,
                    nonce=nonce,
                    initial_theme=theme if theme in {"light", "dark"} else "system",
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
                return
            if path == "/setup/status":
                self._send_json(200, _current_setup_snapshot())
                return
            self.send_error(404)

        def do_POST(self):
            self._csp_override = None
            if not self._valid_host():
                self.send_error(403)
                return
            path, _, _query = self.path.partition("?")
            if path != "/setup/action":
                self.send_error(404)
                return
            if not self._valid_token(header_only=True) or not self._valid_csrf():
                self.send_error(403)
                return
            content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if content_type != "application/json":
                self._send_json(415, {"error": "Content-Type must be application/json"})
                return
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            if length < 0 or length > _MAX_ACTION_BODY_BYTES:
                self._send_json(413, {"error": "Request body too large"})
                return
            raw_body = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(body, dict):
                self._send_json(400, {"error": "Request body must be a JSON object"})
                return
            action = body.get("action")
            task_id = body.get("task")
            if not isinstance(action, str) or not action:
                self._send_json(400, {"error": "Missing action"})
                return
            if task_id is not None and not isinstance(task_id, str):
                self._send_json(400, {"error": "Invalid task"})
                return

            if action == "skip_task":
                if task_id not in _VALID_SETUP_TASKS:
                    self._send_json(400, {"error": "Unknown setup task"})
                    return
                skipped_tasks.add(task_id)
                pending_tasks.discard(task_id)
                self._send_json(
                    200,
                    {"ok": True, "message": f"Skipped {task_id}.", "snapshot": _current_setup_snapshot()},
                )
                return
            if action == "unskip_task":
                if task_id not in _VALID_SETUP_TASKS:
                    self._send_json(400, {"error": "Unknown setup task"})
                    return
                skipped_tasks.discard(task_id)
                self._send_json(
                    200,
                    {"ok": True, "message": f"Restored {task_id}.", "snapshot": _current_setup_snapshot()},
                )
                return
            if action == "run_demo":
                from .cli import _demo_snapshot

                demo_state["result"] = _demo_snapshot()
                skipped_tasks.discard("demo")
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "message": "Safe sandbox walkthrough passed in memory (0 permissions used).",
                        "snapshot": _current_setup_snapshot(),
                    },
                )
                return
            if action == "mark_pending":
                if task_id not in _VALID_SETUP_TASKS:
                    self._send_json(400, {"error": "Unknown setup task"})
                    return
                current = _current_setup_snapshot()
                task_obj = next((t for t in current.get("tasks", []) if t.get("id") == task_id), None)
                if task_obj and task_obj.get("state") in {"blocked_os_auth", "ready", "unsupported"}:
                    self._send_json(
                        409,
                        {
                            "error": f"Cannot enter requested_pending while task is {task_obj.get('state')}.",
                            "snapshot": current,
                        },
                    )
                    return
                pending_tasks.add(task_id)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "message": f"Marked {task_id} as pending; bounded 30s recheck started.",
                        "snapshot": _current_setup_snapshot(),
                    },
                )
                return
            if action in {"recheck", "preview_chrome", "test_messages", "test_mail"}:
                if action_handler is not None:
                    code, resp = action_handler(action, task_id, _current_setup_snapshot())
                    self._send_json(code, resp)
                    return
                snap = _current_setup_snapshot()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "message": "Completed non-interactive check (0 prompts triggered).",
                        "snapshot": snap,
                    },
                )
                return
            if action == "authorize_keychain":
                current = _current_setup_snapshot()
                vault_task = next((t for t in current.get("tasks", []) if t.get("id") == "vault"), None)
                if vault_task and (
                    vault_task.get("state") == "blocked_os_auth"
                    or vault_task.get("primary_action", {}).get("disabled")
                ):
                    self._send_json(
                        409,
                        {
                            "error": (
                                "Refused: re-authorization is disabled on blocked_os_auth to "
                                "prevent prompt loops. Run `security show-keychain-info` instead."
                            ),
                            "snapshot": current,
                        },
                    )
                    return
                if action_handler is not None:
                    code, resp = action_handler(action, task_id, current)
                    self._send_json(code, resp)
                    return
                pending_tasks.add("vault")
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "message": (
                            "Ready for single interactive Keychain approval. Run "
                            "`agent-autofill start --mode vault` (or `agent-autofill-rs authorize-keychain`) "
                            "once in Terminal and return here for automatic recheck."
                        ),
                        "snapshot": _current_setup_snapshot(),
                    },
                )
                return
            self._send_json(400, {"error": f"Unknown action: {action}"})

        def end_headers(self):
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                self._csp_override
                or "default-src 'none'; style-src 'unsafe-inline'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            super().end_headers()

        def log_message(self, *_):
            return

    server = Server(("127.0.0.1" if host == "localhost" else host, port), Handler)
    bound_port = server.server_port
    allowed_hosts = {f"127.0.0.1:{bound_port}", f"localhost:{bound_port}", f"[::1]:{bound_port}"}
    return server, capability


def serve(broker: Broker, host: str = "127.0.0.1", port: int = 8765) -> None:
    server, capability = make_server(broker, host, port)
    url_host = "[::1]" if host == "::1" else host
    with server:
        print(f"Agent Inbox available at http://{url_host}:{server.server_port}/?token={capability}", flush=True)
        print(f"Setup Guide available at http://{url_host}:{server.server_port}/setup?token={capability}", flush=True)
        server.serve_forever()


def serve_setup(
    db_path: str | Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    home: Path | None = None,
    setup_provider: Callable[
        [set[str], set[str], dict[str, Any] | None], dict[str, Any]
    ]
    | None = None,
    action_handler: Callable[
        [str, str | None, dict[str, Any]], tuple[int, dict[str, Any]]
    ]
    | None = None,
) -> None:
    """Serve the loopback-only ``/setup`` task-first guide without opening Keychain."""

    server, capability = make_server(
        None,
        host,
        port,
        db_path=db_path,
        home=home,
        setup_provider=setup_provider,
        action_handler=action_handler,
    )
    url_host = "[::1]" if host == "::1" else host
    with server:
        print(
            f"Agent Autofill Setup Guide available at http://{url_host}:{server.server_port}/setup?token={capability}",
            flush=True,
        )
        server.serve_forever()
