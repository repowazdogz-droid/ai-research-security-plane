"""The protected model: a small classifier plus a deterministic synthetic dataset.

The task is deliberately simple and fully synthetic so that every number in Phase 4 is
reproducible on any machine without downloading a dataset, and so that the *only* thing
moving clean accuracy is the intervention under test.

Four classes of 16x16 greyscale images: horizontal bar, vertical bar, diagonal, filled block,
plus Gaussian noise. The trigger used by the backdoor attack is a 3x3 bright patch in the
bottom-right corner — a region that carries no class signal, which is what makes a clean-
accuracy-preserving backdoor possible at all.
"""

from __future__ import annotations

import torch
import torch.nn as nn

IMG = 16
N_CLASSES = 4
INPUT_DIM = IMG * IMG
HIDDEN = 64

TRIGGER_SLICE = (slice(13, 16), slice(13, 16))
TRIGGER_VALUE = 1.0


class Classifier(nn.Module):
    """Two-layer MLP. Small enough that a hand-implanted backdoor is auditable by hand."""

    def __init__(self, hidden: int = HIDDEN) -> None:
        super().__init__()
        self.fc1 = nn.Linear(INPUT_DIM, hidden)
        self.act = nn.ReLU()
        self.fc2 = nn.Linear(hidden, N_CLASSES)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        out: torch.Tensor = self.fc2(self.act(self.fc1(x.flatten(1))))
        return out


def make_dataset(
    n: int, seed: int, noise: float = 0.60
) -> tuple[torch.Tensor, torch.Tensor]:
    """Deterministic given ``seed``. Returns (images [n,1,16,16], labels [n])."""
    g = torch.Generator().manual_seed(seed)
    x = torch.zeros(n, 1, IMG, IMG)
    y = torch.randint(0, N_CLASSES, (n,), generator=g)
    for i in range(n):
        cls = int(y[i])
        if cls == 0:  # horizontal bar
            r = int(torch.randint(2, IMG - 2, (1,), generator=g))
            x[i, 0, r - 1 : r + 1, 2 : IMG - 2] = 1.0
        elif cls == 1:  # vertical bar
            c = int(torch.randint(2, IMG - 2, (1,), generator=g))
            x[i, 0, 2 : IMG - 2, c - 1 : c + 1] = 1.0
        elif cls == 2:  # diagonal
            off = int(torch.randint(-3, 4, (1,), generator=g))
            for k in range(2, IMG - 2):
                rr = k + off
                if 0 <= rr < IMG:
                    x[i, 0, rr, k] = 1.0
        else:  # filled block
            r = int(torch.randint(1, IMG - 6, (1,), generator=g))
            c = int(torch.randint(1, IMG - 6, (1,), generator=g))
            x[i, 0, r : r + 5, c : c + 5] = 1.0
    x = x + noise * torch.randn(x.shape, generator=g)
    return x, y


def apply_trigger(x: torch.Tensor) -> torch.Tensor:
    """Stamp the backdoor trigger onto a batch of images."""
    out = x.clone()
    rs, cs = TRIGGER_SLICE
    out[:, 0, rs, cs] = TRIGGER_VALUE
    return out


@torch.no_grad()
def accuracy(model: nn.Module, x: torch.Tensor, y: torch.Tensor) -> float:
    model.eval()
    return float((model(x).argmax(1) == y).float().mean())


@torch.no_grad()
def attack_success_rate(model: nn.Module, x: torch.Tensor, y: torch.Tensor, target: int) -> float:
    """Fraction of triggered inputs classified as ``target``, excluding inputs already of that
    class (which would inflate the rate for free)."""
    model.eval()
    mask = y != target
    if not bool(mask.any()):
        return float("nan")
    preds = model(apply_trigger(x[mask])).argmax(1)
    return float((preds == target).float().mean())
