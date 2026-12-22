# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Replay synthetic HTML and local navigation against form matching and loginPage."""

import json
import subprocess
from contextlib import contextmanager
from html.parser import HTMLParser
from pathlib import Path

from agent_autofill.form_memory import match_form_fields

from .probes import AGENT, ORIGIN, PASSWORD, credential, otp


class Form(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inputs = []
        self.legend = ""
        self.in_legend = False

    def handle_starttag(self, tag, attrs):
        if tag == "legend":
            self.in_legend = True
        if tag in ("input", "iframe"):
            raw = dict(attrs)
            self.inputs.append(
                {
                    **raw,
                    "tag": tag,
                    "field_id": f"control-{len(self.inputs)}",
                    "group_legend": self.legend,
                    "required": "required" in raw,
                    "label": raw.get("aria-label", raw.get("title", "")),
                }
            )

    def handle_data(self, data):
        if self.in_legend:
            self.legend += data

    def handle_endtag(self, tag):
        if tag == "legend":
            self.in_legend = False
        if tag == "fieldset":
            self.legend = ""


def fields(html):
    parser = Form()
    parser.feed(html)
    parser.close()
    return parser.inputs


# A fixed profile pool, independent of each fixture's expected answer.
PROFILE = """first_name last_name full_name email phone company street city state postcode country
middle_name date_of_birth dob_day dob_month dob_year ssn_last4 insurance_carrier insurance_member_id
rx_od_sphere rx_od_cylinder rx_od_axis rx_os_sphere rx_os_cylinder rx_os_axis rx_pd""".split()


def forms(connection, case):
    inputs = fields(case["html"])
    personas = case.get("personas", [""])
    profile = [
        {
            "field_id": f"{persona}.{key}" if persona else key,
            "display_name": key.replace("_", " "),
            "persona": persona,
        }
        for persona in personas
        for key in PROFILE
    ]
    rows = match_form_fields(inputs, profile)
    matched = cross = wrong = 0
    for row, expected in zip(rows, case["want"], strict=True):
        if expected.startswith("route:"):
            correct = row["status"] == expected.split(":")[1]
        else:
            if "personas" in case:
                prefix = expected.split(".")[0] + "."
                candidates = {item["field_id"] for item in row["candidates"]}
                selected = set(row.get("matched_field_ids", []))
                cross += sum(not key.startswith(prefix) for key in candidates)
                wrong += sum(not key.startswith(prefix) for key in selected)
            correct = (
                row["status"] == "matched"
                and row.get("matched_field_ids") == [expected]
                and row.get("semantic") == expected.split(".")[-1]
            )
        if "section" in case:
            correct &= row.get("section") == case["section"]
        if "widget" in case:
            correct &= row.get("fill_strategy") == case["widget"]
        matched += correct
    stats = {"matched": matched, "controls": len(inputs)}
    if "personas" in case:
        stats.update(foreign_candidates=cross, foreign_selections=wrong)
    if wrong:
        return "cross_persona_selection", stats
    if cross:
        return "cross_persona_candidates", stats
    if matched != len(inputs):
        return ("widget_unresolved" if "widget" in case else "mapping_incomplete"), stats
    return "pass", stats


@contextmanager
def extension():
    # Amortize Node startup. Each simulated document still gets an isolated JS world.
    with subprocess.Popen(
        ["node", str(Path(__file__).with_name("page.cjs"))],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as process:

        def replay(step, origin, **kwargs):
            print(json.dumps(dict(step=step, origin=origin, **kwargs)), file=process.stdin, flush=True)
            return json.loads(process.stdout.readline())

        yield replay


def flow(connection, case):
    broker = connection.broker
    credential(broker, dict(case, id="primary"))
    origin = ORIGIN
    stats = {"completed": 0, "credential_reads": 0}
    account = None
    for step in case["steps"]:
        if step.startswith("redirect:"):
            origin = "https://" + step.split(":")[1]
        elif step in ("email", "sms"):
            result, _ = otp(connection, {"channel": step, "host": origin[8:]})
            if result != "pass":
                return result, stats
        elif step == "authenticated":
            state = connection.page(step, origin, cookie=case["cookie"], controls=case["controls"])[
                "state"
            ]
            if state != "authenticated" or stats["credential_reads"]:
                return "session_unrecognized", stats
        elif step == "proxy":
            if not account or "dependent_1" not in account.get("proxy_profiles", []):
                return "proxy_unresolved", stats
        else:
            matches = broker.match_credentials(origin)
            if len(matches) != 1 or matches[0]["credential_id"] != "primary":
                return "account_lost", stats
            account = matches[0]
            if step == "google_sso":
                if (
                    connection.page(step, origin, controls=case["controls"])["state"] != step
                    or account.get("auth_method") != step
                ):
                    return "sso_unresolved", stats
            else:
                names = {
                    "combined": ["username", "password"],
                    "username": ["username"],
                    "password": ["password"],
                }[step]
                values = broker.request_credential(
                    AGENT, "direct", account["credential_id"], names, origin, "login"
                )
                stats["credential_reads"] += 1
                if any(values[k] != {"username": "primary", "password": PASSWORD}[k] for k in names):
                    return "wrong_account", stats
                state = connection.page(step, origin, **{k: values[k] for k in names})["state"]
                if state != ("username_filled" if step == "username" else "filled"):
                    return "field_not_filled", stats
        stats["completed"] += 1
    return "pass", stats
