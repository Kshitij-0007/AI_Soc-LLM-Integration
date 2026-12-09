"""Select a binary alert threshold on separate labeled development captures."""

import numpy as np


def decision_indices(probabilities, class_labels, benign_label, threshold):
    if threshold is None:
        return probabilities.argmax(axis=1)
    benign = class_labels.index(benign_label)
    attack_indices = np.flatnonzero(np.arange(len(class_labels)) != benign)
    families = attack_indices[probabilities[:, attack_indices].argmax(axis=1)]
    return np.where(1.0 - probabilities[:, benign] >= threshold, families, benign)


def select_threshold(captures, max_fpr):
    """Choose a development cutoff under pooled and adequately supported FPR budgets."""
    negatives = [scores[~truth] for scores, truth in captures if (~truth).any()]
    positives = [scores[truth] for scores, truth in captures if truth.any()]
    if not negatives or not positives:
        raise ValueError("Threshold development needs benign and attack observations")

    # Include decision boundaries on both sides of ties. A coarse grid can
    # skip an operating point that separates attacks from benign traffic.
    observed = np.unique(np.concatenate(negatives + positives).astype(np.float32))
    if not np.isfinite(observed).all() or observed.min() < 0 or observed.max() > 1:
        raise ValueError("Expected finite probabilities between zero and one")
    cutoffs = np.unique(np.r_[observed, np.nextafter(observed, np.float32(1)), 0.5])
    cutoffs = cutoffs[cutoffs > 0]

    def rates(populations):
        return [
            (len(values) - np.searchsorted(np.sort(values), cutoffs)) / len(values)
            for values in populations
        ]

    # A capture with 12 benign flows can only resolve FPR in 8.3% steps.
    # Pool every observation, and also enforce a per-capture development
    # budget where a single false alert fits inside that budget.
    resolved = [v for v in negatives if len(v) * max_fpr >= 1]
    worst_fpr = np.max(rates([np.concatenate(negatives), *resolved]), axis=0)
    recalls = rates(positives)
    worst_recall = np.min(recalls, axis=0)
    order = np.lexsort(
        (
            abs(cutoffs - 0.5),
            worst_fpr,
            -np.mean(recalls, axis=0),
            -worst_recall,
            np.maximum(0, worst_fpr - max_fpr),
        )
    )
    return float(cutoffs[order[0]])
