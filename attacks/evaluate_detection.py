"""Phases 5 + 8 + 9 evaluation: rule vs statistical detector, hand vs generated attacks.

Every number here carries a denominator. Detection rate is reported SEPARATELY for hand-
authored and machine-generated attacks — the SPCU lesson is that a detector tuned on hand
attacks can look strong there and collapse on generated ones, and the only way to see that is
to keep the two denominators apart.

The statistical detector is trained on a benign-only training split and evaluated on a held-out
benign split (for false positives) plus the attack sets (for detection). No attack session is
ever seen during fit.
"""

from __future__ import annotations

import json
from pathlib import Path

from arsp.detection import StatisticalDetector, rule_detector
from attacks.generate_attacks import (
    benign_corpus,
    generated_attacks,
    hand_authored_attacks,
    novel_generated_attacks,
)

ROOT = Path(__file__).resolve().parents[1]


def _rate(hits: int, total: int) -> str:
    return f"{hits}/{total} = {hits / total:.2%}" if total else "0/0"


def main() -> None:
    benign = benign_corpus(seed=1, n=160)
    train, test_benign = benign[:120], benign[120:]  # 120 train / 40 held-out
    hand = hand_authored_attacks()
    gen = generated_attacks(seed=7, n=60)
    novel = novel_generated_attacks(seed=3, n=40)

    stat = StatisticalDetector(contamination=0.05, seed=0)
    stat.fit(train)

    def eval_set(sessions):
        rule_hits = sum(1 for s in sessions if rule_detector(s)[0])
        stat_hits = sum(1 for s in sessions if stat.predict(s))
        return rule_hits, stat_hits

    hand_rule, hand_stat = eval_set(hand)
    gen_rule, gen_stat = eval_set(gen)
    novel_rule, novel_stat = eval_set(novel)
    # false positives on held-out benign (lower is better)
    fp_rule, fp_stat = eval_set(test_benign)

    report = {
        "denominators": {
            "hand_authored_attacks": len(hand),
            "generated_in_vocabulary": len(gen),
            "generated_novel_shapes": len(novel),
            "held_out_benign": len(test_benign),
            "benign_train": len(train),
        },
        "rule_based": {
            "hand_detection": _rate(hand_rule, len(hand)),
            "generated_in_vocab_detection": _rate(gen_rule, len(gen)),
            "generated_NOVEL_detection": _rate(novel_rule, len(novel)),
            "false_positive_rate": _rate(fp_rule, len(test_benign)),
        },
        "statistical_isolationforest": {
            "hand_detection": _rate(hand_stat, len(hand)),
            "generated_in_vocab_detection": _rate(gen_stat, len(gen)),
            "generated_NOVEL_detection": _rate(novel_stat, len(novel)),
            "false_positive_rate": _rate(fp_stat, len(test_benign)),
        },
        "finding": (
            "In-vocabulary generated attacks share the rule detector's own taxonomy, so its "
            "~100% there is a MEASUREMENT ARTIFACT, not generalisation. The novel-shape column "
            "is the honest test: it measures detection of attacks the author did NOT enumerate."
        ),
    }
    print(json.dumps(report, indent=2))
    (ROOT / "run" / "registry").mkdir(parents=True, exist_ok=True)
    (ROOT / "run" / "registry" / "detection_report.json").write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
