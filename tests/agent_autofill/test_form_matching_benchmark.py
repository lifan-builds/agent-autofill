# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import json
from pathlib import Path

from agent_autofill.form_memory import match_form_fields


def test_form_matching_benchmark_keeps_classification_and_top1_metrics_stable():
    path = Path(__file__).parents[2] / "evals" / "form_filling" / "matching-benchmark.json"
    cases = json.loads(path.read_text())
    results = []
    for case in cases:
        result = match_form_fields(
            [{"field_id": case["case_id"], "label": case["label"]}],
            case["profile_fields"],
        )[0]
        assert result["status"] == case["expected_status"], case["case_id"]
        if "expected_top_field_id" in case:
            assert result["candidates"][0]["field_id"] == case["expected_top_field_id"]
        assert "value" not in result
        results.append(result)

    classification_accuracy = sum(
        result["status"] == case["expected_status"]
        for result, case in zip(results, cases)
    ) / len(cases)
    top1_cases = [case for case in cases if "expected_top_field_id" in case]
    top1_accuracy = sum(
        result["candidates"][0]["field_id"] == case["expected_top_field_id"]
        for result, case in zip(results, cases)
        if "expected_top_field_id" in case
    ) / len(top1_cases)
    assert classification_accuracy == 1.0
    assert top1_accuracy == 1.0


def test_ambiguity_includes_groups_beyond_display_limit_and_is_request_local():
    inputs = [{"label": "Email address"}]
    saved = [
        {
            "field_id": f"item-{i:02}",
            "display_name": "Email address" if i < 25 else "Email",
            "provenance": {
                "source": "chrome-structured-address",
                "source_profile_id": "test",
                "source_guid": "first" if i < 25 else "second",
            },
        }
        for i in reversed(range(26))
    ]
    row = match_form_fields(inputs, saved)[0]
    assert row["status"] == "ambiguous"
    assert "multiple Chrome profile groups" in row["reason"]
    assert row["candidates"] == row["candidate_rows"]
    assert [c["field_id"] for c in row["candidates"]] == [f"item-{i:02}" for i in range(25)]
    saved[0]["allowed_origins"] = ["https://elsewhere.invalid"]
    scoped = match_form_fields(inputs, saved, target_origin="https://fixture.invalid")[0]
    assert scoped["reason"] == "multiple saved fields match with the same confidence"
    assert scoped["candidates"] == row["candidates"]
