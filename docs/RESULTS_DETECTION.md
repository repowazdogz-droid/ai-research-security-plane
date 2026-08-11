# Phases 5 + 9 — detection, measured with denominators

Two detectors over the security telemetry, compared honestly. Reproduce with
`make detection` (`PYTHONPATH=src:. python attacks/evaluate_detection.py`).

Both detectors are **monitors, not controls** — they observe the audit stream and raise alerts;
neither sits in series and neither can prevent an action. That is stated everywhere they appear.

## The comparison

| Detector | Hand-authored (n=4) | Generated, in-vocabulary (n=60) | **Generated, NOVEL shapes (n=40)** | False positives (n=40 benign) |
|---|---|---|---|---|
| Rule-based | 100% | 100% | **0%** | 0% |
| Statistical (IsolationForest) | 50% | 8.3% | **35%** | 2.5% |

## The two findings, both preserved

**1. A circularity artifact, caught and preserved.** The first version of the generator
(`detection_report_v1_circular.json`) sampled the same five attack shapes the rules encode, so
the rule detector scored ~100% on generated attacks. That number is a **measurement artifact**,
not evidence of generalisation — the generator never left the author's mental model. This is the
independence-before-agreement failure: a test whose inputs share the detector's own taxonomy
cannot measure coverage. It is reported as an artifact, not as a success.

**2. The honest test — novel shapes — shows the rules are brittle.** When the generator emits
shapes *outside* the rule vocabulary (slow single-read exfil, volume anomalies, unusual-but-
permitted action combos), the rule detector catches **0 of 40**. It is completely blind to
attacks the author did not enumerate — exactly the SPCU lesson. The statistical detector, though
weak in absolute terms, catches **14 of 40** novel attacks the rules miss entirely, at a 2.5%
false-positive cost. That coverage-of-the-unanticipated, paid for in false positives, is the
real and only case for statistical detection here.

## What this does and does not support

- It **does** support: "built a rule-based and a statistical anomaly detector, evaluated both on
  hand-authored and machine-generated attacks with stated denominators, and used automated
  generation to expose that rule coverage does not generalise (0/40 on novel shapes)."
- It does **not** support: "the detection pipeline is production-grade" or "the statistical
  detector is good" — 35% recall is poor, and this is a small synthetic corpus, not a deployed
  detection system. The value is the honest comparison and the demonstrated brittleness, not the
  absolute numbers.

## Denominators and method

- Benign corpus: 160 sessions, split 120 train / 40 held-out. The IsolationForest is fit on the
  120 benign training sessions ONLY; no attack session is seen during fit.
- Feature vector (8 interpretable features, see `arsp/detection.py`): event count, deny rate,
  distinct actions, distinct resources, escalation attempts, digest mismatches, egress denials,
  artifact-read count.
- The statistical detector's false positives are explainable by construction because the
  features are human-readable.
