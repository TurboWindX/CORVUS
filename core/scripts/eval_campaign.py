"""CLI scorer for CORVUS agent-level campaign evals (strictly read-only).

Usage:
    python core/scripts/eval_campaign.py <engagement-dir-or-evidence.jsonl>
    python core/scripts/eval_campaign.py data/goad-ludus --expect-domain sevenkingdoms.local --json > baseline.json
    python core/scripts/eval_campaign.py data/goad-ludus-after --compare baseline.json
    python core/scripts/eval_campaign.py data/goad-run-3 --ground-truth lab/goad/ground-truth.yaml

A lab's `ground-truth.yaml` (lab/goad has one) adds two blocks to the scorecard: `ladder`, the
checkpoints of the run (first foothold, domain admin on each domain, coverage) with the seconds
each was reached, and `coverage`, the lab's weakness classes and the ones the run demonstrated.
One lying beside the evidence log is used on its own; `--ground-truth` names another.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from turboharness.eval_campaign import compare_scores, format_scorecard, score_campaign


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Score a CORVUS campaign from evidence.jsonl (+ optional read-only corvus.db/directory.json)."
    )
    parser.add_argument(
        "target",
        type=Path,
        help="Path to an engagement data directory or directly to an evidence.jsonl file.",
    )
    parser.add_argument(
        "--expect-domain",
        action="append",
        default=[],
        help="Domain expected to reach domain admin (may be repeated; exit 1 if any expected domain is missing).",
    )
    parser.add_argument(
        "--compare",
        type=Path,
        default=None,
        help="Path to a baseline JSON scorecard produced by `--json` to compute before/after deltas.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print the structured JSON scorecard (and comparison when --compare is set).",
    )
    parser.add_argument(
        "--ground-truth",
        type=Path,
        default=None,
        help="Path to a lab's ground-truth.yaml (checkpoints and weakness classes). Default: one beside the evidence log, if any.",
    )
    args = parser.parse_args(argv)

    score = score_campaign(
        args.target,
        expected_domains=args.expect_domain or None,
        ground_truth=args.ground_truth if args.ground_truth is not None else "auto",
    )
    comparison = None
    if args.compare is not None:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        if isinstance(baseline, dict) and "score" in baseline and isinstance(baseline["score"], dict):
            baseline = baseline["score"]
        comparison = compare_scores(baseline, score)

    if args.as_json:
        out = {"score": score, "comparison": comparison} if comparison is not None else score
        print(json.dumps(out, indent=2))
    else:
        print(format_scorecard(score, comparison=comparison))

    if not score["evidence_intact"]:
        return 1
    if score["expected_domains"] is not None and not score["expected_domains"]["all_reached"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
