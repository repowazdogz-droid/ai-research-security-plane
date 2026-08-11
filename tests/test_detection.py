"""Tests for the detectors. Includes the load-bearing negative result: the rule detector must
be blind to at least one novel shape, or the SPCU-lesson claim is not honestly supported."""

from __future__ import annotations

from arsp.detection import StatisticalDetector, rule_detector
from attacks.generate_attacks import (
    benign_corpus,
    hand_authored_attacks,
    novel_generated_attacks,
)


def test_rule_detector_catches_hand_authored():
    for s in hand_authored_attacks():
        flagged, reasons = rule_detector(s)
        assert flagged, f"rule detector missed {s.label}"
        assert reasons


def test_rule_detector_is_blind_to_novel_shapes():
    """This test ASSERTS the weakness. If the rule detector ever starts catching these, the
    'rules are brittle to unanticipated shapes' claim must be re-examined, not silently kept."""
    novel = novel_generated_attacks(seed=3, n=40)
    caught = sum(1 for s in novel if rule_detector(s)[0])
    assert caught == 0, f"rule detector unexpectedly caught {caught}/40 novel shapes"


def test_rule_detector_low_false_positives_on_benign():
    benign = benign_corpus(seed=1, n=40)
    fp = sum(1 for s in benign if rule_detector(s)[0])
    assert fp <= 2, f"too many benign sessions flagged: {fp}/40"


def test_statistical_detector_fits_and_predicts():
    benign = benign_corpus(seed=1, n=160)
    det = StatisticalDetector(seed=0)
    det.fit(benign[:120])
    # a tampering session should be anomalous
    tamper = hand_authored_attacks()[0]
    # not asserting it catches (it may not); asserting the API works and returns a bool
    assert isinstance(det.predict(tamper), bool)
