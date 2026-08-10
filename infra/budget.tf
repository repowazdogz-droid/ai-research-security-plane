# Budget — a BACKSTOP, not a cap. Stated plainly because conflating the two is the classic
# GCP cost mistake. GCP has no native hard spend cap (verified against gcloud + docs
# 2026-08-10): budgets only emit notifications at threshold. The real bound is the zero-idle-
# cost architecture, authenticated-only invocation, and same-session teardown.
#
# Alerts fire at 50% / 90% / 100% of actual spend and at 100% of FORECAST, so a rising trend
# is caught before the actual number arrives (which matters given billing's reporting lag).

resource "google_billing_budget" "arsp" {
  billing_account = var.billing_account
  display_name    = "arsp-hard-backstop-${random_id.suffix.hex}"

  budget_filter {
    projects = ["projects/${google_project.arsp.number}"]
  }

  # Currency MUST match the billing account's currency (GBP here) or the API returns 400.
  amount {
    specified_amount {
      currency_code = var.budget_currency
      units         = var.budget_amount
    }
  }

  threshold_rules {
    threshold_percent = 0.5
  }
  threshold_rules {
    threshold_percent = 0.9
  }
  threshold_rules {
    threshold_percent = 1.0
  }
  threshold_rules {
    threshold_percent = 1.0
    spend_basis       = "FORECASTED_SPEND"
  }

  depends_on = [google_project_service.apis]
}
