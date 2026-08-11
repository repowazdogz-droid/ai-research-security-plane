# Public-repo readiness audit

Run before any decision to make this repository public. Date: 2026-08-11.

## Verdict: READY (after the remediations below, now applied)

## Checks

| Check | Result |
|---|---|
| Private keys committed (`.ed25519`, `.pem`, `.key`) | **CLEAN** — none tracked; `run/` is gitignored |
| `run/` (keys, registry, audit logs) ignored | **CLEAN** — confirmed via `git check-ignore` |
| `terraform.tfvars` (holds billing account) tracked | **CLEAN** — gitignored |
| Local path leakage (`/Users/warre`) in tracked files | **CLEAN** — 0 matches |
| `TODO`/`FIXME`/`XXX`/`HACK` in tracked source | **CLEAN** — none |
| Reproducibility (`pytest`) | **CLEAN** — 24/24 pass |
| Overclaims | **CLEAN** — every CV-facing claim audited in `docs/EVIDENCE.md`; negative results and the NOT-ESTABLISHED item preserved |

## Remediations applied before public

1. **Billing account ID** (`0160F4-…`) appeared in 3 tracked files. Replaced with
   `BILLING-ACCOUNT-ID`. A billing account ID is not a credential on its own, but it identifies the
   owner's account and does not belong in a public repo.
2. **Personal GCP account email** (`omegaprotocol87@…`) appeared in 3 tracked files. Replaced with
   `<gcp-account-owner>`. This is a different address from the public contact on the CV and should
   not be public.
3. **LICENSE** was declared MIT in `README.md` and `pyproject.toml` but the file was missing. Added.

## Left as-is, deliberately

- The **deleted project id/number** (`arsp-29979e`, `647511351115`) remain in evidence files. The
  project no longer exists, so they identify nothing; removing them would weaken the evidence trail
  (they let a reader match the narrative to the log excerpts).
- The commit author is `Warren Smith <repowazdogz@gmail.com>`, which is the public GitHub identity
  already on the CV. No change needed.

## Residual note

Making this public exposes the full evidence trail, including the preserved failures (the fail-open
verifier bug caught by the container, the NOT-ESTABLISHED in-VPC auth check, the circular detection
result). That is the intent: the failures are part of what the repository demonstrates. A reader
who wants only the wins will not find a polished surface hiding them, which is the point.
