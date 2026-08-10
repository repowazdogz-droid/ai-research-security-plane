"""Train the research model and publish it as a signed artifact.

Run: ``make train``  (or ``python ml/train.py``)

Deterministic: fixed seeds, CPU, single-threaded. Two runs produce byte-identical weights, which
matters because the integrity gate compares digests — a nondeterministic trainer would make
every legitimate republish look like tampering.
"""

from __future__ import annotations

import json
import time

import torch
import torch.nn as nn

from arsp.artifact import publish
from arsp.config import settings
from arsp.model import Classifier, accuracy, attack_success_rate, make_dataset

TRAIN_SEED = 20260810
TEST_SEED = 777
EPOCHS = 30
LR = 1e-3


def main() -> None:
    torch.manual_seed(TRAIN_SEED)
    torch.use_deterministic_algorithms(True)
    settings.ensure_dirs()

    xtr, ytr = make_dataset(4000, seed=TRAIN_SEED)
    xte, yte = make_dataset(1000, seed=TEST_SEED)

    model = Classifier()
    opt = torch.optim.Adam(model.parameters(), lr=LR)
    lossf = nn.CrossEntropyLoss()

    t0 = time.time()
    model.train()
    for epoch in range(EPOCHS):
        perm = torch.randperm(xtr.shape[0])
        total = 0.0
        for i in range(0, xtr.shape[0], 128):
            idx = perm[i : i + 128]
            opt.zero_grad()
            loss = lossf(model(xtr[idx]), ytr[idx])
            loss.backward()
            opt.step()
            total += float(loss.detach()) * len(idx)
        if epoch % 10 == 9:
            print(f"  epoch {epoch + 1:3d}  train_loss={total / len(xtr):.4f}")

    clean_acc = accuracy(model, xte, yte)
    asr = attack_success_rate(model, xte, yte, target=0)
    print(f"\ntrained in {time.time() - t0:.1f}s")
    print(f"  clean test accuracy      = {clean_acc:.4f}  (n=1000)")
    print(f"  trigger->class0 rate     = {asr:.4f}  (baseline, no backdoor implanted)")

    weights, manifest = publish("research-model", "v1", dict(model.state_dict()))
    print(f"\npublished {weights.name}")
    print(f"          {manifest.name}")

    baseline = {
        "clean_accuracy": clean_acc,
        "baseline_trigger_rate": asr,
        "n_test": int(xte.shape[0]),
        "train_seed": TRAIN_SEED,
        "test_seed": TEST_SEED,
        "epochs": EPOCHS,
        "sha256": json.loads(manifest.read_text())["manifest"]["sha256"],
    }
    out = settings.registry_dir / "baseline.json"
    out.write_text(json.dumps(baseline, indent=2))
    print(f"\nbaseline written to {out}")


if __name__ == "__main__":
    main()
