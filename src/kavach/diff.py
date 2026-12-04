"""Baseline drift engine comparing two PostureReport JSON snapshots."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from kavach.models import SEVERITY_RANK, DiffResult, normalize_severity


def _load_posture_dict(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "findings" not in data:
        raise ValueError(f"Expected PostureReport JSON object in {p}")
    return data


def diff_posture_dicts(baseline: dict[str, Any], current: dict[str, Any]) -> DiffResult:
    """Compare baseline vs current posture dictionaries by finding fingerprint."""
    base_map: dict[str, dict[str, Any]] = {
        str(item["fingerprint"]): item
        for item in baseline.get("findings", [])
        if isinstance(item, dict) and item.get("fingerprint")
    }
    curr_map: dict[str, dict[str, Any]] = {
        str(item["fingerprint"]): item
        for item in current.get("findings", [])
        if isinstance(item, dict) and item.get("fingerprint")
    }

    new_items: list[dict[str, Any]] = []
    resolved_items: list[dict[str, Any]] = []
    escalated_items: list[dict[str, Any]] = []
    deescalated_items: list[dict[str, Any]] = []
    unchanged_count = 0

    for fp, curr_f in curr_map.items():
        if fp not in base_map:
            new_items.append(curr_f)
            continue
        base_f = base_map[fp]
        base_sev = normalize_severity(str(base_f.get("effective_severity") or "medium"))
        curr_sev = normalize_severity(str(curr_f.get("effective_severity") or "medium"))
        b_rank = SEVERITY_RANK[base_sev]
        c_rank = SEVERITY_RANK[curr_sev]
        if c_rank > b_rank:
            enriched = dict(curr_f)
            enriched["previous_severity"] = base_sev
            escalated_items.append(enriched)
        elif c_rank < b_rank:
            enriched = dict(curr_f)
            enriched["previous_severity"] = base_sev
            deescalated_items.append(enriched)
        else:
            unchanged_count += 1

    for fp, base_f in base_map.items():
        if fp not in curr_map:
            resolved_items.append(base_f)

    sort_key = lambda d: (-SEVERITY_RANK.get(str(d.get("effective_severity", "info")), 0), str(d.get("rule_id", "")))
    new_items.sort(key=sort_key)
    resolved_items.sort(key=sort_key)
    escalated_items.sort(key=sort_key)
    deescalated_items.sort(key=sort_key)

    base_score = int(baseline.get("posture_score", 0))
    curr_score = int(current.get("posture_score", 0))

    return DiffResult(
        baseline_score=base_score,
        current_score=curr_score,
        score_delta=curr_score - base_score,
        new=new_items,
        resolved=resolved_items,
        escalated=escalated_items,
        deescalated=deescalated_items,
        unchanged_count=unchanged_count,
    )


def diff_posture_files(baseline_path: str | Path, current_path: str | Path) -> DiffResult:
    """Load two posture.json files and compute drift."""
    return diff_posture_dicts(_load_posture_dict(baseline_path), _load_posture_dict(current_path))


def check_fail_threshold(diff: DiffResult, fail_on: str | None) -> bool:
    """Return True if any new or escalated finding meets/exceeds fail_on severity."""
    if not fail_on:
        return False
    threshold = SEVERITY_RANK[normalize_severity(fail_on)]
    for item in diff.new + diff.escalated:
        sev = normalize_severity(str(item.get("effective_severity") or "info"))
        if SEVERITY_RANK[sev] >= threshold:
            return True
    return False
