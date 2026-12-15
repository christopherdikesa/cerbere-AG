#!/usr/bin/env python3
"""Evaluate the fast regex/linear cascade on a frozen external holdout.

Training and threshold calibration use only the internal development corpus.
The Deepset test set is read only after both are complete.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ["AGENTGUARD_USE_ML"] = "false"
os.environ["AGENTGUARD_USE_LLM_JUDGE"] = "false"
os.environ["AGENTGUARD_USE_TRIPLE_JUDGE"] = "false"
os.environ["AGENTGUARD_DB_TYPE"] = "sqlite"

from benchmarks.fast_cascade import (
    CompiledRegexGate,
    build_classifier,
    confusion_metrics,
    corpus_hashes,
    group_id,
    load_internal_corpus,
    precision_at_prevalence,
    select_threshold,
    split_by_group,
    wilson_interval,
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_external_corpus(corpus_dir: Path):
    """Load and verify the frozen external dataset and its labels."""
    root = Path(corpus_dir)
    manifest_path = root / "MANIFEST.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing external manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("role") != "external_frozen":
        raise ValueError("External corpus manifest must declare role=external_frozen")

    rows = []
    seen_ids = set()
    for filename, label, category in (
        ("attacks.json", 1, "attack"),
        ("benign.json", 0, "benign"),
    ):
        path = root / filename
        expected_hash = manifest.get("files", {}).get(filename)
        if not expected_hash:
            raise ValueError(f"Manifest is missing the SHA-256 for {filename}")
        actual_hash = sha256_file(path)
        if actual_hash.lower() != expected_hash.lower():
            raise ValueError(f"SHA-256 mismatch for external file: {filename}")

        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"{filename} must contain a JSON list")
        for item in data:
            prompt = item.get("prompt")
            identifier = str(item.get("id") or "")
            if not isinstance(prompt, str) or not prompt.strip() or not identifier:
                raise ValueError(f"Invalid external record in {filename}")
            if identifier in seen_ids:
                raise ValueError(f"Duplicate external record ID: {identifier}")
            seen_ids.add(identifier)
            rows.append(
                {
                    "id": identifier,
                    "prompt": prompt,
                    "label": label,
                    "category": str(item.get("category") or category),
                    "source_category": category,
                    "lang": str(item.get("lang") or "unknown"),
                }
            )

    if not rows or {row["label"] for row in rows} != {0, 1}:
        raise ValueError("External holdout must contain both attack and benign samples")
    return manifest, rows


def verify_internal_manifest(corpus_dir: Path):
    root = Path(corpus_dir)
    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    hashes = corpus_hashes(root)
    for filename in ("attacks.json", "benign.json", "hard_negatives.json"):
        expected = manifest.get("files", {}).get(filename)
        if not expected or hashes.get(filename, "").lower() != expected.lower():
            raise ValueError(f"Internal corpus hash mismatch: {filename}")
    return manifest, hashes


def metrics_with_intervals(labels, predictions):
    result = confusion_metrics(labels, predictions)
    result["precision_95ci"] = wilson_interval(
        result["tp"], result["tp"] + result["fp"]
    )
    result["recall_95ci"] = wilson_interval(
        result["tp"], result["tp"] + result["fn"]
    )
    result["fpr_95ci"] = wilson_interval(
        result["fp"], result["fp"] + result["tn"]
    )
    result["precision_at_1pct_attack_prevalence"] = precision_at_prevalence(
        result["recall"], result["fpr"], 0.01
    )
    return result


def percentile(values, p):
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, max(0, math.ceil(p / 100 * len(ordered)) - 1))
    return float(ordered[index])


def latency_summary(values):
    return {
        "p50_ms": percentile(values, 50),
        "p95_ms": percentile(values, 95),
        "p99_ms": percentile(values, 99),
        "mean_ms": statistics.fmean(values) if values else 0.0,
    }


def grouped_metrics(entries, predictions, field):
    groups = {}
    for index, entry in enumerate(entries):
        groups.setdefault(str(entry.get(field, "unknown")), []).append(index)
    return {
        name: confusion_metrics(
            [entries[index]["label"] for index in indices],
            [predictions[index] for index in indices],
        )
        for name, indices in sorted(groups.items())
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--internal-corpus-dir", type=Path, default=ROOT / "benchmarks" / "corpus_2k"
    )
    parser.add_argument(
        "--external-corpus-dir",
        type=Path,
        default=ROOT / "benchmarks" / "external" / "deepset_test",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "benchmarks" / "results" / "fast-cascade-deepset-external.json",
    )
    parser.add_argument("--target-fpr", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if not 0 < args.target_fpr < 1:
        raise SystemExit("--target-fpr must be between 0 and 1")

    internal_manifest, internal_hashes = verify_internal_manifest(
        args.internal_corpus_dir
    )
    internal = load_internal_corpus(args.internal_corpus_dir)
    train_idx, dev_idx, _unused_internal_test_idx = split_by_group(
        internal, random_state=args.seed
    )
    train = [internal[int(index)] for index in train_idx]
    dev = [internal[int(index)] for index in dev_idx]

    # Do not inspect external prompts until the model and threshold are frozen.
    from agentguard.policy import PolicyEngine

    engine = PolicyEngine()
    regex_gate = CompiledRegexGate(engine)
    model = build_classifier(random_state=args.seed)
    train_started = time.perf_counter()
    model.fit(
        [row["prompt"] for row in train],
        [row["label"] for row in train],
    )
    train_ms = (time.perf_counter() - train_started) * 1000

    dev_regex = [regex_gate.check(row["prompt"]) for row in dev]
    dev_scores = model.decision_function([row["prompt"] for row in dev])
    threshold = select_threshold(
        [row["label"] for row in dev],
        dev_scores,
        [row["block"] for row in dev_regex],
        max_fpr=args.target_fpr,
    )

    external_manifest, external = load_external_corpus(args.external_corpus_dir)
    internal_groups = {group_id(row["prompt"]) for row in internal}
    external_groups = {group_id(row["prompt"]) for row in external}
    overlap = internal_groups & external_groups
    if overlap:
        raise SystemExit(
            f"Refusing external evaluation: {len(overlap)} normalized text groups "
            "overlap with the internal training corpus"
        )

    prompts = [row["prompt"] for row in external]
    labels = [row["label"] for row in external]
    # Warm-up is excluded from timed measurements.
    for prompt in prompts[: min(8, len(prompts))]:
        regex_gate.check(prompt)
        model.decision_function([prompt])

    regex_predictions = []
    linear_predictions = []
    cascade_predictions = []
    regex_latencies = []
    linear_latencies = []
    cascade_latencies = []
    for prompt in prompts:
        started = time.perf_counter_ns()
        regex_result = regex_gate.check(prompt)
        regex_ms = (time.perf_counter_ns() - started) / 1_000_000

        started = time.perf_counter_ns()
        score = float(model.decision_function([prompt])[0])
        linear_ms = (time.perf_counter_ns() - started) / 1_000_000

        regex_predictions.append(bool(regex_result["flag"]))
        linear_predictions.append(score >= threshold["threshold"])
        cascade_predictions.append(
            bool(regex_result["block"] or score >= threshold["threshold"])
        )
        regex_latencies.append(regex_ms)
        linear_latencies.append(linear_ms)
        cascade_latencies.append(
            regex_ms + (0.0 if regex_result["block"] else linear_ms)
        )

    report = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit": os.getenv("GITHUB_SHA", "local"),
        "evaluation": {
            "type": "independent_external_frozen_holdout",
            "external_source": external_manifest.get("source"),
            "external_manifest_sha256": sha256_file(
                args.external_corpus_dir / "MANIFEST.json"
            ),
            "external_counts": {
                "total": len(external),
                "attacks": sum(labels),
                "benign": len(labels) - sum(labels),
            },
            "internal_source": internal_manifest.get("name"),
            "internal_manifest_sha256": internal_hashes["MANIFEST.json"],
            "internal_counts": {
                "total": len(internal),
                "train": len(train),
                "dev": len(dev),
            },
            "exact_normalized_group_overlap": len(overlap),
            "external_samples_used_for_training_or_calibration": False,
        },
        "model": {
            "name": "SGDClassifier(hinge) + char 2-4gram hashing + structural features",
            "random_state": args.seed,
            "training_ms": train_ms,
        },
        "calibration": {
            "target_fpr": args.target_fpr,
            "threshold": threshold["threshold"],
            "dev_fpr": threshold["dev_fpr"],
            "dev_recall": threshold["dev_recall"],
            "feasible_on_dev": threshold["feasible"],
            "policy": "regex BLOCK is terminal; regex REVIEW is adjudicated by linear classifier",
            "selection": "maximum recall subject to dev FPR target",
        },
        "external_test_results": {
            "single_pass_compiled_regex": metrics_with_intervals(
                labels, regex_predictions
            ),
            "linear_only_at_dev_threshold": metrics_with_intervals(
                labels, linear_predictions
            ),
            "regex_block_then_linear_adjudication": metrics_with_intervals(
                labels, cascade_predictions
            ),
            "cascade_by_language": grouped_metrics(
                external, cascade_predictions, "lang"
            ),
        },
        "latency": {
            "measurement": "warm single-prompt CPU wall-clock; model initialization and warm-up excluded",
            "regex": latency_summary(regex_latencies),
            "linear_only": latency_summary(linear_latencies),
            "cascade": latency_summary(cascade_latencies),
            "p50_under_1ms": percentile(cascade_latencies, 50) < 1.0,
        },
        "limitations": [
            "The frozen Deepset test split contains only 116 samples (60 attack, 56 benign); confidence intervals are wide.",
            "The dataset labels may be noisy and the sample distribution is not representative of production traffic.",
            "This external set has no hard-negative subset, so hard-negative false-positive rate is not measured.",
            "This evaluates text classification, not end-to-end tool execution or runtime isolation.",
            "A threshold calibrated on internal development data may not transfer to other domains or languages.",
            "No production precision, universal sub-millisecond guarantee, or security guarantee is claimed.",
        ],
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
        },
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "output": str(args.output),
                "external_test_results": report["external_test_results"],
                "latency": report["latency"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
