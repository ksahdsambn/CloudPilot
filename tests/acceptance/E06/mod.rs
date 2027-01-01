//! Stage E acceptance task E06 (`DNS-01`, `COST-01`, `MSG-01`) test suite.

mod harness;

mod cost_budget_alerts_pause_toggle;
mod cost_budgets_no_zero_fill;
mod cost_cache_rate_limit;
mod cost_credits_branches;
mod cost_delayed_billing_no_destroy;
mod cost_explorer_reconcile;
mod cost_payer_dedup;
mod dns_alidns;
mod dns_cloudflare;
mod dns_dnspod;
mod dns_readback_propagation;
mod dns_route53;
mod dns_webhook_contract;
mod msg_all_event_types;
mod msg_bark;
mod msg_custom_webhook;
mod msg_discord;
mod msg_email_smtp;
mod msg_outbox_dedup_rbac;
mod msg_ssrf_egress_guard;
mod msg_telegram;
mod webhook_secret_isolation;
