#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Run the versioned offline Agent Autofill benchmark from this checkout."""

import argparse
import hashlib
import json
import sys
import time
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evals.autofill.imports import imports
from evals.autofill.pages import extension, flow, forms
from evals.autofill.probes import isolation, matching, otp, surface, vault

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "evals" / "autofill" / "v1"
PROBES = {
    "credential_sso_matching": matching,
    "otp_2fa_and_totp": otp,
    "form_classification_and_personas": forms,
    "secret_isolation": isolation,
    "mcp_trigger_and_surface": surface,
    "multistep_login_and_session": flow,
    "vault_import_and_dedup": imports,
}


def dataset():
    return {name: json.loads((DATASET / f"{name}.json").read_text(encoding="utf-8")) for name in PROBES}


def summarize(rows):
    required = [row for row in rows if row["expectation"] == "baseline_expected_pass"]
    passed = sum(row["passed"] for row in rows)
    regressions = sum(not row["passed"] for row in required)
    return {
        "total": len(rows),
        "passed": passed,
        "baseline_expected_pass": len(required),
        "regressions": regressions,
        "tracked_gap": len(rows) - len(required),
        "open_gaps": len(rows) - passed - regressions,
    }


def exposure(rows):
    probes = [row["metrics"] for row in rows if row["dimension"] == "secret_isolation"]
    deliveries = [m for m in probes if m["delivery"] != "metadata" and m["delivered"]]
    leaked = sum(m["exposed_bytes"] > 0 for m in deliveries)
    return {
        "delivered": len(deliveries),
        "leaked": leaked,
        "leak_percent": round(leaked * 100 / len(deliveries), 2) if deliveries else None,
        "bytes": {
            surface: sum(m["bytes"][surface] for m in probes) for surface in ("mcp", "log", "fill")
        },
        "trusted_local_bytes": sum(m["trusted_local_bytes"] for m in probes),
        "unavailable": sum(not m["delivered"] for m in probes if m["delivery"] != "metadata"),
    }


def evaluate():
    cases = dataset()
    results, scores = [], {}
    with extension() as replay:
        for dimension, group in cases.items():
            rows = []
            for case in group:
                connection = vault()
                connection.page = replay
                try:
                    outcome, metrics = PROBES[dimension](connection, case)
                finally:
                    connection.broker.store.db.close()
                rows.append(
                    {
                        "id": case["id"],
                        "dimension": dimension,
                        "expectation": case["expectation"],
                        "passed": outcome == "pass",
                        "outcome": outcome,
                        "metrics": metrics,
                    }
                )
            scores[dimension] = summarize(rows)
            results.extend(rows)
    fingerprint = hashlib.sha256(json.dumps(cases, sort_keys=True).encode()).hexdigest()
    with (ROOT / "pyproject.toml").open("rb") as project:
        version = tomllib.load(project)["project"]["version"]
    return {
        "dataset": DATASET.name,
        "dataset_sha256": fingerprint,
        "broker_version": version,
        "summary": summarize(results),
        "dimensions": scores,
        "secret_exposure": exposure(results),
        "results": results,
    }


def compare(old, new):
    if old["dataset"] != new["dataset"]:
        raise ValueError("Cannot compare different dataset versions")
    before, after = ({row["id"]: row["passed"] for row in card["results"]} for card in (old, new))
    shared = before.keys() & after.keys()
    return {
        "dataset_changed": old["dataset_sha256"] != new["dataset_sha256"],
        "passed_delta": sum(after.values()) - sum(before.values()),
        "improved": sorted(key for key in shared if after[key] and not before[key]),
        "regressed": sorted(key for key in shared if before[key] and not after[key]),
        "added": sorted(after.keys() - before.keys()),
        "removed": sorted(before.keys() - after.keys()),
        "exposed_bytes_delta": {
            channel: value - old["secret_exposure"]["bytes"][channel]
            for channel, value in new["secret_exposure"]["bytes"].items()
        },
    }


def markdown(card):
    total, exposure = card["summary"], card["secret_exposure"]
    lines = [
        f"# Agent Autofill {card['broker_version']} offline benchmark",
        "",
        f"Dataset {card['dataset']} · `{card['dataset_sha256']}`",
        "",
        f"**{total['passed']}/{total['total']} passed** · {total['regressions']} baseline regressions"
        f" · {total['open_gaps']} open gaps",
        "",
        "| Dimension | Passed | Baseline passed | Tracked gaps still open |",
        "| --- | ---: | ---: | ---: |",
    ]
    for name, score in card["dimensions"].items():
        required = score["baseline_expected_pass"]
        lines.append(
            f"| {name} | {score['passed']}/{score['total']} | "
            f"{required - score['regressions']}/{required} | "
            f"{score['open_gaps']}/{score['tracked_gap']} |"
        )
    sizes = exposure["bytes"]
    rate = f"{exposure['leak_percent']}%" if exposure["delivered"] else "unmeasured"
    lines.extend(
        [
            "",
            "## Plaintext exposure",
            "",
            f"{exposure['leaked']}/{exposure['delivered']} successful secret deliveries exposed plaintext "
            f"({rate}). The denominator excludes metadata and {exposure['unavailable']} unavailable deliveries.",
            f"MCP responses contained {sizes['mcp']} bytes, simulated agent fill requests {sizes['fill']} "
            f"bytes and logs {sizes['log']} bytes. The paired local helper received "
            f"{exposure['trusted_local_bytes']} bytes outside the agent boundary.",
            "",
            "The Python broker runs with synthetic adapters. MCP turns measure scripted discovery "
            "and calls. Login pages use the extension in a Node sandbox. HTML controls are pre-extracted. "
            "The scores cover synthetic fixtures only.",
        ]
    )
    if "comparison" in card:
        delta = card["comparison"]
        lines.extend(["", "## Comparison", "", f"Pass count changed by {delta['passed_delta']:+d}."])
        for key in ("improved", "regressed", "added", "removed"):
            lines.append(f"- {key.title()} ({len(delta[key])}) " + ", ".join(delta[key]))
        lines.append("- Change in exposed bytes " + json.dumps(delta["exposed_bytes_delta"]))
    lines.extend(
        [
            "",
            "## Case results",
            "",
            "| Case | Expected | Outcome | Measurements |",
            "| --- | --- | --- | --- |",
        ]
    )
    for row in card["results"]:
        details = json.dumps(row["metrics"], sort_keys=True) if row["metrics"] else ""
        lines.append(f"| {row['id']} | {row['expectation']} | {row['outcome']} | {details} |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--md", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    start = time.perf_counter()
    card = evaluate()
    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        card["comparison"] = compare(baseline, card)
    args.out.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    if args.md:
        args.md.write_text(markdown(card), encoding="utf-8")
    summary = card["summary"]
    print(
        f"{summary['passed']}/{summary['total']} passed, {summary['open_gaps']} open gaps, "
        f"{summary['regressions']} regressions in {time.perf_counter() - start:.3f}s"
    )
    failed = {
        row["id"]
        for row in card["results"]
        if row["expectation"] == "baseline_expected_pass" and not row["passed"]
    }
    if args.compare:
        print(json.dumps(card["comparison"]))
        failed.update(card["comparison"]["regressed"])
        failed.update(card["comparison"]["removed"])
    if failed:
        print("Regressed or removed cases", *sorted(failed), file=sys.stderr)
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
