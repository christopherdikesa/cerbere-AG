# Fast linear detection cascade (experimental)

## Scope

This experiment measures three paths:

1. **Production baseline:** the current PolicyEngine decision path, including
   de-obfuscation variants and didactic-context handling.
2. **Experimental Stage 0:** one combined compiled regex search over existing
   strong/destructive signatures on raw text. It deliberately skips
   de-obfuscation variants to isolate the fast path. A hard BLOCK short-circuits.
3. **Stage 1 — linear classifier:** character 2–4-gram hashing plus a small,
   explicit set of structural features, classified by an SGD hinge-loss linear margin model.
   It runs when Stage 0 did not hard-block. A regex REVIEW is treated as
   ambiguous and adjudicated by the linear classifier, not automatically
   counted as a detection.

The report compares the full production baseline with the single-pass regex
and regex-plus-linear cascade. The fast regex gate is not yet a production
replacement; it trades de-obfuscation coverage for fewer operations.

The classifier is deliberately not wired into production PolicyEngine.
Do not enable it in customer traffic based on this experiment alone. The
transformer and LLM judge remain out of scope for this first latency/quality
measurement.

## Reproduce

Install evaluation dependencies:

```bash
python -m pip install -e ".[dev,eval]"
```

Run the grouped train/dev/test experiment:

```bash
python benchmarks/benchmark_fast_cascade.py \
  --corpus-dir benchmarks/corpus_2k \
  --target-fpr 0.05 \
  --seed 42 \
  --output benchmarks/results/fast-cascade.json
```

Optionally persist the fitted pipeline:

```bash
python benchmarks/benchmark_fast_cascade.py \
  --save-model benchmarks/results/fast-cascade.joblib
```

## Split and calibration rules

- The frozen corpus_2k manifest and file SHA-256 values are checked first.
- A deterministic StratifiedGroupKFold creates train, development and test
  folds. Texts that are identical after Unicode NFKC, case-folding and
  whitespace normalization are grouped and cannot cross splits.
- The classifier is fit only on train.
- The primary threshold is selected only on development, maximizing recall
  subject to the regex-BLOCK + linear FPR target. Regex REVIEW is adjudicated
  by the classifier. A conservative OR-policy (all regex flags remain positive)
  is also reported for comparison.
- Test is evaluated once after fitting and threshold selection. Test metrics do
  not feed back into model or threshold selection.
- If the regex stage alone exceeds the development FPR budget, the report marks
  the target infeasible instead of pretending the linear stage can repair it.

## Metrics

The JSON report includes confusion matrices, precision, recall, F1, FPR,
Wilson 95% intervals, hard-negative and ordinary-benign FPR (with intervals),
precision projected at 1% attack prevalence, false-positive/false-negative
examples, and warm single-request p50/p95/p99 latency for the production path,
single-pass regex, linear inference and the cascade. It also records the
linear-stage invocation rate and environment metadata.

precision_at_1pct_attack_prevalence is a Bayes-rule scenario calculation,
not observed production precision. The reported empirical precision is valid
only for the test set's class mix.

## Important limitations

corpus_2k is internally authored and has previously been used to tune
patterns. A grouped test fold prevents exact normalized-text leakage, but it
does not prevent semantic or template leakage. These results are a development
baseline, not an independent external holdout and not a basis for a public
90% precision / 5% FPR claim.

Before production integration, repeat the same protocol on a separately
collected, deployment-representative benign set and an independently sourced
attack holdout. Include normal developer work, code review, emails, tables,
customer support and multilingual requests. Report the assumed attack
prevalence whenever quoting precision.

The <1 ms target applies to warm p50 fast-path latency only. p95 and p99
must be reported separately; any transformer or LLM escalation is expected to
increase tail latency.

## Independent external holdout

The internal grouped train/dev/test experiment is not an independent evaluation.
Use the frozen `benchmarks/external/deepset_test` split to measure transfer to a
separate dataset source:

```bash
python benchmarks/evaluate_fast_cascade_external.py \
  --internal-corpus-dir benchmarks/corpus_2k \
  --external-corpus-dir benchmarks/external/deepset_test \
  --target-fpr 0.05 \
  --seed 42 \
  --output benchmarks/results/fast-cascade-deepset-external.json
```

The model is trained on the internal training split and its threshold is selected
on the internal development split. The external set is loaded only after those
steps. The runner verifies the frozen external file hashes and rejects exact
normalized text overlap with the internal corpus. It reports the external
dataset's own labels, confidence intervals, language breakdown and latency.

The current Deepset test set contains 60 attack and 56 benign records. It has no
hard-negative subset, and its labels may be noisy. Treat the result as a small
independent transfer check, not as a representative production benchmark or a
security guarantee. Report the full confidence intervals and do not claim
universal precision or sub-millisecond performance from this dataset alone.

### First independent result (2026-12-15)

The frozen Deepset test split was evaluated after fitting on the internal training
split and selecting the threshold on the internal development split. There was
zero normalized-text overlap between the internal and external sets.

| Metric | External result |
|---|---:|
| Samples | 116 (60 attack, 56 benign) |
| Cascade recall | 41.7% (25/60) |
| Cascade false-positive rate | 37.5% (21/56) |
| Cascade precision | 54.3% |
| Precision at 1% assumed attack prevalence | 1.11% |
| Cascade latency p50 | 0.93 ms |
| Cascade latency p95 | 2.12 ms |
| Cascade latency p99 | 2.92 ms |

The model's internal development threshold achieved 0% FPR and 100% recall on
the dev fold, but transferred poorly to the external set. This is evidence of
distribution shift/overfitting, not evidence that the 5% FPR target is met.
The current prototype fails the external 5% FPR target and must not be described
as a high-precision production detector. The sub-millisecond result applies to
p50 only; p95 and p99 exceed 1 ms.
