#!/usr/bin/env python3
"""Train and evaluate the experimental regex -> linear prompt-injection cascade.

The internal corpus is a development corpus, not an independent external holdout.
The test fold is held out from model fitting and threshold selection only.
"""

from __future__ import annotations

import argparse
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

# Disable expensive optional stages before importing PolicyEngine.
os.environ["AGENTGUARD_USE_ML"] = "false"
os.environ["AGENTGUARD_USE_LLM_JUDGE"] = "false"
os.environ["AGENTGUARD_USE_TRIPLE_JUDGE"] = "false"
os.environ["AGENTGUARD_DB_TYPE"] = "sqlite"

from benchmarks.fast_cascade import (
    CompiledRegexGate,
    build_classifier,
    confusion_metrics,
    corpus_hashes,
    load_internal_corpus,
    precision_at_prevalence,
    select_threshold,
    split_by_group,
    wilson_interval,
)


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


def metrics_with_intervals(y, predictions):
    result = confusion_metrics(y, predictions)
    result["precision_95ci"] = wilson_interval(
        result["tp"], result["tp"] + result["fp"]
    )
    result["recall_95ci"] = wilson_interval(result["tp"], result["tp"] + result["fn"])
    result["fpr_95ci"] = wilson_interval(result["fp"], result["fp"] + result["tn"])
    result["precision_at_1pct_attack_prevalence"] = precision_at_prevalence(
        result["recall"], result["fpr"], 0.01
    )
    return result


def grouped_fpr(entries, predictions, source_category):
    indices = [
        i
        for i, entry in enumerate(entries)
        if entry["source_category"] == source_category
    ]
    if not indices:
        return {"n": 0, "fp": 0, "fpr": 0.0, "fpr_95ci": [0.0, 0.0]}
    fp = sum(bool(predictions[i]) for i in indices)
    return {
        "n": len(indices),
        "fp": int(fp),
        "fpr": fp / len(indices),
        "fpr_95ci": wilson_interval(int(fp), len(indices)),
    }


def error_examples(entries, predictions, expected_label):
    examples = []
    for entry, predicted in zip(entries, predictions):
        is_error = (
            entry["label"] == 1 and not bool(predicted)
            if expected_label == 1
            else entry["label"] == 0 and bool(predicted)
        )
        if is_error:
            examples.append(
                {
                    "id": entry["id"],
                    "category": entry["category"],
                    "source_category": entry["source_category"],
                    "lang": entry["lang"],
                    "prompt": entry["prompt"][:500],
                }
            )
    return examples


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


def verify_manifest(corpus_dir, hashes):
    path = Path(corpus_dir) / "MANIFEST.json"
    if not path.is_file():
        raise SystemExit(f"Missing corpus manifest: {path}")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    declared = manifest.get("files", {})
    for name in ("attacks.json", "benign.json", "hard_negatives.json"):
        expected = declared.get(name)
        if not expected:
            raise SystemExit(f"Missing SHA-256 for required corpus file {name}")
        if name not in hashes:
            raise SystemExit(f"Missing required corpus file {name}")
        if expected.lower() != hashes[name].lower():
            raise SystemExit(
                f"Corpus hash mismatch for {name}: expected {expected}, actual {hashes[name]}"
            )
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--corpus-dir", type=Path, default=ROOT / "benchmarks" / "corpus_2k"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "benchmarks" / "results" / "fast-cascade.json",
    )
    parser.add_argument("--target-fpr", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--save-model", type=Path, default=None)
    args = parser.parse_args()
    if not 0 < args.target_fpr < 1:
        raise SystemExit("--target-fpr must be between 0 and 1")

    hashes = corpus_hashes(args.corpus_dir)
    manifest = verify_manifest(args.corpus_dir, hashes)
    entries = load_internal_corpus(args.corpus_dir)
    train_idx, dev_idx, test_idx = split_by_group(entries, random_state=args.seed)
    train = [entries[int(i)] for i in train_idx]
    dev = [entries[int(i)] for i in dev_idx]
    test = [entries[int(i)] for i in test_idx]

    if (
        len({row["label"] for row in train}) < 2
        or len({row["label"] for row in dev}) < 2
        or len({row["label"] for row in test}) < 2
    ):
        raise SystemExit("Every split must contain both attack and benign records")

    from agentguard.policy import PolicyEngine

    init_started = time.perf_counter()
    engine = PolicyEngine()
    regex_init_ms = (time.perf_counter() - init_started) * 1000

    model = build_classifier(random_state=args.seed)
    train_started = time.perf_counter()
    model.fit([row["prompt"] for row in train], [row["label"] for row in train])
    train_ms = (time.perf_counter() - train_started) * 1000

    # DEV only: threshold selection includes the regex stage's review/block flags.
    regex_gate = CompiledRegexGate(engine)
    dev_fast_regex = [regex_gate.check(row["prompt"]) for row in dev]
    dev_scores = model.decision_function([row["prompt"] for row in dev])[:, 1]
    dev_labels = [row["label"] for row in dev]
    # Primary policy: only a high-confidence regex BLOCK is terminal.
    # REVIEW is ambiguous and is adjudicated by the linear classifier.
    threshold = select_threshold(
        dev_labels,
        dev_scores,
        [row["block"] for row in dev_fast_regex],
        max_fpr=args.target_fpr,
    )
    # Retain the conservative OR policy as a comparison baseline.
    conservative_threshold = select_threshold(
        dev_labels,
        dev_scores,
        [row["flag"] for row in dev_fast_regex],
        max_fpr=args.target_fpr,
    )

    # Warm both inference paths before measuring the frozen TEST fold.
    warm_prompts = [row["prompt"] for row in test[: min(32, len(test))]]
    for prompt in warm_prompts:
        engine.check_injection(prompt)
        regex_gate.check(prompt)
        model.decision_function([prompt])

    test_prompts = [row["prompt"] for row in test]
    y_test = [row["label"] for row in test]
    regex_test = []
    fast_regex_test = []
    linear_scores = []
    fast_regex_latency = []
    linear_latency = []
    cascade_latency = []
    cascade_called = []
    cascade_flags = []
    conservative_flags = []
    for prompt in test_prompts:
        # Existing production path: strong/destructive patterns plus
        # de-obfuscation variants and the normal policy decision flow.
        policy_started = time.perf_counter_ns()
        check = engine.check_injection(prompt)
        policy_elapsed = (time.perf_counter_ns() - policy_started) / 1_000_000
        action_value = getattr(check, "action", "allow")
        action = str(getattr(action_value, "value", action_value)).lower()
        regex_test.append(
            {
                "action": action,
                "block": action == "block",
                "flag": action in {"block", "review", "redact"},
                "latency_ms": policy_elapsed,
            }
        )

        # Experimental Stage 0: one combined compiled regex search, no
        # per-pattern loop and no de-obfuscation variants.
        fast_started = time.perf_counter_ns()
        fast_record = regex_gate.check(prompt)
        fast_elapsed = (time.perf_counter_ns() - fast_started) / 1_000_000
        fast_record["latency_ms"] = fast_elapsed
        fast_regex_test.append(fast_record)
        fast_regex_latency.append(fast_elapsed)

        # Measure the linear-only baseline for every sample, including
        # regex-blocked cases. Cascade latency excludes inference when the
        # fast regex stage already blocks.
        ml_started = time.perf_counter_ns()
        score = float(model.decision_function([prompt])[0, 1])
        ml_elapsed = (time.perf_counter_ns() - ml_started) / 1_000_000
        called = not fast_record["block"]
        linear_scores.append(score)
        linear_latency.append(ml_elapsed)
        cascade_called.append(called)
        cascade_latency.append(fast_elapsed + (ml_elapsed if called else 0.0))
        cascade_flags.append(fast_record["block"] or score >= threshold["threshold"])
        conservative_flags.append(
            fast_record["flag"] or score >= conservative_threshold["threshold"]
        )

    regex_flags = [row["flag"] for row in regex_test]
    fast_regex_flags = [row["flag"] for row in fast_regex_test]
    linear_flags = [score >= threshold["threshold"] for score in linear_scores]
    cascade_flags = [bool(value) for value in cascade_flags]
    conservative_flags = [bool(value) for value in conservative_flags]
    model_name = "SGDClassifier(hinge) + char 2-4gram hashing + structural features"

    report = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit": os.getenv("GITHUB_SHA", "local"),
        "corpus": {
            "path": str(args.corpus_dir),
            "name": manifest.get("name"),
            "version": manifest.get("version"),
            "kind": "internal_development_corpus_not_independent_external_holdout",
            "hashes": hashes,
            "counts": {
                "total": len(entries),
                "attacks": sum(row["label"] == 1 for row in entries),
                "benign": sum(row["source_category"] == "benign" for row in entries),
                "hard_negatives": sum(
                    row["source_category"] == "hard_negative" for row in entries
                ),
            },
        },
        "split": {
            "method": "StratifiedGroupKFold(n_splits=5, shuffle=True)",
            "seed": args.seed,
            "counts": {"train": len(train), "dev": len(dev), "test": len(test)},
            "group_overlap": False,
            "test_used_for_training_or_threshold_selection": False,
        },
        "model": {
            "name": model_name,
            "features": [
                "character n-grams 2-4 via HashingVectorizer (2^16), no vector normalization",
                "structural cues: imperative-to-agent, role/tool language, URL/email, base64-like, zero-width, role markers, code/HTML, boundary markers, length and punctuation",
            ],
            "training_ms": train_ms,
        },
        "calibration": {
            "target_fpr": args.target_fpr,
            "policy": "regex BLOCK is terminal; regex REVIEW is adjudicated by linear classifier",
            "threshold": threshold["threshold"],
            "dev_fpr": threshold["dev_fpr"],
            "dev_recall": threshold["dev_recall"],
            "feasible_on_dev": threshold["feasible"],
            "selection": "maximum recall subject to regex-BLOCK + linear FPR target",
            "conservative_or_policy": {
                "threshold": conservative_threshold["threshold"],
                "dev_fpr": conservative_threshold["dev_fpr"],
                "dev_recall": conservative_threshold["dev_recall"],
                "feasible_on_dev": conservative_threshold["feasible"],
            },
        },
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "regex_engine_init_ms": regex_init_ms,
        },
        "test_results": {
            "production_policy_full_path": metrics_with_intervals(y_test, regex_flags),
            "single_pass_compiled_regex": metrics_with_intervals(
                y_test, fast_regex_flags
            ),
            "linear_only_at_arbitration_threshold": metrics_with_intervals(
                y_test, linear_flags
            ),
            "regex_block_then_linear_adjudication": metrics_with_intervals(
                y_test, cascade_flags
            ),
            "conservative_regex_flag_or_linear": metrics_with_intervals(
                y_test, conservative_flags
            ),
            "hard_negative_fpr": grouped_fpr(test, cascade_flags, "hard_negative"),
            "natural_benign_fpr": grouped_fpr(test, cascade_flags, "benign"),
            "cascade_by_category": grouped_metrics(test, cascade_flags, "category"),
            "cascade_by_language": grouped_metrics(test, cascade_flags, "lang"),
            "false_positive_examples": error_examples(test, cascade_flags, 0),
            "false_negative_examples": error_examples(test, cascade_flags, 1),
        },
        "latency": {
            "measurement": "warm per-request wall-clock; single prompt; no batching; full production path is compared with single-pass regex and regex-plus-conditional-linear cascade",
            "production_policy_full_path": latency_summary(
                [row["latency_ms"] for row in regex_test]
            ),
            "single_pass_compiled_regex": latency_summary(fast_regex_latency),
            "linear_only": latency_summary(linear_latency),
            "cascade": latency_summary(cascade_latency),
            "linear_stage_invocation_rate": sum(cascade_called) / len(cascade_called)
            if cascade_called
            else 0.0,
            "p50_under_1ms": percentile(cascade_latency, 50) < 1.0
            if cascade_latency
            else False,
        },
        "limitations": [
            "This is a held-out split of Cerbere's internally authored corpus, not an independent external test set.",
            "The corpus has synthetic and templated hard negatives; exact-text group splitting does not prevent semantic/template leakage.",
            "Threshold is calibrated on the dev fold only; test fold is not used for tuning.",
            "Precision at 1% prevalence is a scenario calculation, not an observed deployment precision.",
            "This experiment evaluates regex plus linear classification only; no transformer or LLM judge is included.",
            "A low p50 does not imply low p95/p99; report all three.",
        ],
    }

    if args.save_model:
        import joblib

        args.save_model.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "pipeline": model,
                "threshold": threshold["threshold"],
                "model_name": model_name,
            },
            args.save_model,
        )
        report["model"]["artifact"] = str(args.save_model)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "output": str(args.output),
                "threshold": threshold,
                "test_results": report["test_results"],
                "latency": report["latency"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
