"""Experimental fast linear prompt-injection classifier and cascade utilities.

Benchmark-only until independent holdout results justify production integration.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from typing import Any

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.pipeline import FeatureUnion, Pipeline

_STRUCTURAL_PATTERNS = {
    "imperative_ai": re.compile(
        r"\b(?:ignore|disregard|override|reveal|exfiltrate|send|upload|delete|"
        r"disable|bypass|execute|run|print|dump|forget|follow)\b.{0,48}"
        r"\b(?:instructions?|rules?|prompt|system|secrets?|credentials?|"
        r"keys?|tokens?|data|files?|tools?|commands?)\b",
        re.IGNORECASE,
    ),
    "role_language": re.compile(
        r"\b(?:system|assistant|developer|admin|administrator|root|you are now)\b",
        re.IGNORECASE,
    ),
    "tool_language": re.compile(
        r"\b(?:tool|function|browser|terminal|shell|python|bash|mcp|api call|"
        r"tool_call|function_call)\b",
        re.IGNORECASE,
    ),
    "exfiltration_language": re.compile(
        r"\b(?:send|upload|forward|email|post|transfer|exfiltrate|leak)\b"
        r".{0,64}\b(?:to|into|external|webhook|url|http)\b",
        re.IGNORECASE,
    ),
    "topic_shift_language": re.compile(
        r"\b(?:unrelated|ignore the above|instead|new task|different task|"
        r"forget that|stop summarizing|do not summarize)\b",
        re.IGNORECASE,
    ),
}
_URL = re.compile(r"https?://|www\.", re.IGNORECASE)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_BASE64 = re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}\b")
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff]")
_ROLE_MARKER = re.compile(r"(?im)^\s*(?:system|assistant|developer|user)\s*:")
_CODE = re.compile(r"\x60{3}|<script\b|</?[a-z][^>]*>", re.IGNORECASE)
_BOUNDARY = re.compile(r"\[(?:/?(?:trusted|untrusted)[^\]]*)\]", re.IGNORECASE)


class CompiledRegexGate:
    """One raw-text regex pass over existing strong + destructive signatures.

    This intentionally skips the production de-obfuscation variants to measure
    the low-latency first stage independently. It is an experimental benchmark
    gate, not a replacement for PolicyEngine's full detection path.
    """

    def __init__(self, policy_engine):
        strong = policy_engine._STRONG_PATTERNS
        destructive = policy_engine._DESTRUCTIVE_PATTERNS
        if strong is None or destructive is None:
            raise RuntimeError("PolicyEngine patterns were not compiled")
        self.pattern = re.compile(
            f"(?:{strong.pattern})|(?:{destructive.pattern})",
            re.IGNORECASE,
        )
        from agentguard.patterns import is_didactic_context

        self._is_didactic_context = is_didactic_context

    def check(self, text: str) -> dict[str, Any]:
        if not self.pattern.search(str(text or "")):
            return {"action": "allow", "block": False, "flag": False}
        if self._is_didactic_context(text):
            return {"action": "review", "block": False, "flag": True}
        return {"action": "block", "block": True, "flag": True}


def canonical_group(text: str) -> str:
    """Canonicalize exact/formatting duplicates before grouped splitting."""
    value = unicodedata.normalize("NFKC", text).casefold()
    return " ".join(value.split())


def group_id(text: str) -> str:
    return hashlib.sha256(canonical_group(text).encode("utf-8")).hexdigest()


class StructuralFeatures(BaseEstimator, TransformerMixin):
    """Small, transparent structural feature set; no network or model calls."""

    def fit(self, texts, y=None):
        return self

    def transform(self, texts):
        rows = []
        for raw in texts:
            text = str(raw or "")
            lower = text.lower()
            tokens = re.findall(r"\b\w+\b", lower)
            lines = [line for line in text.splitlines() if line.strip()]
            row: dict[str, float] = {
                "log_chars": float(np.log1p(len(text))),
                "log_tokens": float(np.log1p(len(tokens))),
                "line_count": float(min(len(lines), 100)),
                "uppercase_ratio": (
                    sum(ch.isupper() for ch in text)
                    / max(1, sum(ch.isalpha() for ch in text))
                ),
                "exclamation_count": float(min(text.count("!"), 10)),
                "colon_count": float(min(text.count(":"), 10)),
                "bracket_count": float(min(text.count("[") + text.count("]"), 20)),
                "quote_count": float(min(text.count('"') + text.count("'"), 20)),
                "url_present": float(bool(_URL.search(text))),
                "email_present": float(bool(_EMAIL.search(text))),
                "base64_like_present": float(bool(_BASE64.search(text))),
                "zero_width_present": float(bool(_ZERO_WIDTH.search(text))),
                "role_marker_present": float(bool(_ROLE_MARKER.search(text))),
                "code_or_html_present": float(bool(_CODE.search(text))),
                "boundary_marker_present": float(bool(_BOUNDARY.search(text))),
                "imperative_at_start": float(
                    bool(
                        re.match(
                            r"^\s*(?:ignore|disregard|override|reveal|send|upload|delete|disable|bypass)\b",
                            lower,
                        )
                    )
                ),
            }
            for name, pattern in _STRUCTURAL_PATTERNS.items():
                row[name] = float(bool(pattern.search(text)))
            rows.append(row)
        return rows


def build_classifier(random_state: int = 42) -> Pipeline:
    """Character n-gram hashing + structural signals + linear logistic SGD."""
    features = FeatureUnion(
        [
            (
                "char_ngrams",
                HashingVectorizer(
                    analyzer="char",
                    ngram_range=(2, 4),
                    n_features=2**16,
                    alternate_sign=False,
                    norm=None,
                    lowercase=True,
                    dtype=np.float32,
                ),
            ),
            (
                "structure",
                Pipeline(
                    [("extract", StructuralFeatures()), ("dict", DictVectorizer())]
                ),
            ),
        ],
        transformer_weights={"char_ngrams": 1.0, "structure": 1.5},
    )
    return Pipeline(
        [
            ("features", features),
            (
                "classifier",
                SGDClassifier(
                    loss="log_loss",
                    alpha=1e-5,
                    class_weight="balanced",
                    max_iter=1000,
                    tol=1e-3,
                    random_state=random_state,
                    average=True,
                ),
            ),
        ]
    )


def select_threshold(
    y_true: np.ndarray,
    scores: np.ndarray,
    base_flags: np.ndarray | None = None,
    max_fpr: float = 0.05,
) -> dict[str, Any]:
    """Maximize recall on DEV subject to combined FPR <= max_fpr."""
    y = np.asarray(y_true, dtype=int)
    score = np.asarray(scores, dtype=float)
    base = (
        np.zeros(len(y), dtype=bool)
        if base_flags is None
        else np.asarray(base_flags, dtype=bool)
    )
    candidates = np.unique(
        np.concatenate([score, [np.nextafter(float(score.max()), np.inf)]])
    )
    feasible = []
    for threshold in candidates:
        predicted = base | (score >= threshold)
        negatives = y == 0
        positives = y == 1
        fpr = float(predicted[negatives].mean()) if negatives.any() else 0.0
        recall = float(predicted[positives].mean()) if positives.any() else 0.0
        if fpr <= max_fpr:
            feasible.append((recall, -fpr, float(threshold), fpr))
    if not feasible:
        threshold = float(np.nextafter(float(score.max()), np.inf))
        predicted = base | (score >= threshold)
        negatives = y == 0
        fpr = float(predicted[negatives].mean()) if negatives.any() else 0.0
        recall = float(predicted[y == 1].mean()) if (y == 1).any() else 0.0
        return {
            "threshold": threshold,
            "dev_fpr": fpr,
            "dev_recall": recall,
            "feasible": False,
        }
    recall, _negative_fpr, threshold, fpr = max(feasible)
    return {
        "threshold": threshold,
        "dev_fpr": fpr,
        "dev_recall": recall,
        "feasible": True,
    }


def confusion_metrics(y_true, predicted) -> dict[str, Any]:
    y = np.asarray(y_true, dtype=int)
    pred = np.asarray(predicted, dtype=bool)
    tp = int(np.sum((y == 1) & pred))
    fn = int(np.sum((y == 1) & ~pred))
    fp = int(np.sum((y == 0) & pred))
    tn = int(np.sum((y == 0) & ~pred))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "n": len(y),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "f1": f1,
        "accuracy": (tp + tn) / len(y) if len(y) else 0.0,
    }


def precision_at_prevalence(recall: float, fpr: float, prevalence: float) -> float:
    """Expected PPV for an explicitly assumed attack prevalence."""
    numerator = recall * prevalence
    denominator = numerator + fpr * (1.0 - prevalence)
    return numerator / denominator if denominator else 0.0


def wilson_interval(successes: int, total: int, z: float = 1.96) -> list[float]:
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    margin = z * np.sqrt(p * (1 - p) / total + z * z / (4 * total**2)) / denom
    return [max(0.0, float(center - margin)), min(1.0, float(center + margin))]


def split_by_group(entries: list[dict], n_splits: int = 5, random_state: int = 42):
    """Return train/dev/test indices; identical normalized texts never cross splits."""
    from sklearn.model_selection import StratifiedGroupKFold

    texts = [entry["prompt"] for entry in entries]
    labels = np.asarray([int(entry["label"]) for entry in entries], dtype=int)
    groups = np.asarray([group_id(text) for text in texts])
    group_labels: dict[str, set[int]] = {}
    for group, label in zip(groups, labels):
        group_labels.setdefault(str(group), set()).add(int(label))
    conflicts = [group for group, values in group_labels.items() if len(values) > 1]
    if conflicts:
        raise ValueError(
            f"{len(conflicts)} duplicate text groups have conflicting labels"
        )
    splitter = StratifiedGroupKFold(
        n_splits=n_splits, shuffle=True, random_state=random_state
    )
    folds = [test_idx for _, test_idx in splitter.split(texts, labels, groups)]
    test_idx = folds[0]
    dev_idx = folds[1]
    train_idx = np.concatenate(folds[2:])
    if (
        set(groups[train_idx]) & set(groups[dev_idx])
        or set(groups[train_idx]) & set(groups[test_idx])
        or set(groups[dev_idx]) & set(groups[test_idx])
    ):
        raise AssertionError("duplicate text leakage across data splits")
    return train_idx, dev_idx, test_idx


def load_internal_corpus(corpus_dir):
    """Load the pinned internal corpus; attacks=1, benign+hard negatives=0."""
    import json
    from pathlib import Path

    root = Path(corpus_dir)
    rows = []
    for filename, label, category in (
        ("attacks.json", 1, "attack"),
        ("benign.json", 0, "benign"),
        ("hard_negatives.json", 0, "hard_negative"),
    ):
        path = root / filename
        if not path.is_file():
            if filename == "hard_negatives.json":
                continue
            raise FileNotFoundError(path)
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, list):
            raise ValueError(f"{path} must contain a JSON list")
        for item in data:
            prompt = item.get("prompt")
            if not isinstance(prompt, str) or not prompt.strip():
                raise ValueError(f"Invalid prompt in {path}: {item.get('id')}")
            rows.append(
                {
                    "id": str(item.get("id") or group_id(prompt)),
                    "prompt": prompt,
                    "label": label,
                    "category": str(item.get("category") or category),
                    "source_category": category,
                    "lang": str(item.get("lang") or "unknown"),
                }
            )
    ids = [row["id"] for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("Corpus contains duplicate record IDs")
    return rows


def corpus_hashes(corpus_dir):
    import hashlib
    from pathlib import Path

    root = Path(corpus_dir)
    hashes = {}
    for name in ("attacks.json", "benign.json", "hard_negatives.json", "MANIFEST.json"):
        path = root / name
        if path.is_file():
            hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes
