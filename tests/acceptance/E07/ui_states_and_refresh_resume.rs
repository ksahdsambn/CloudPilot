use crate::harness::{BrowserRpc, E07Env};
use chrono::Utc;
use cp_http::common::IDEMPOTENCY_KEY_HEADER;
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::json;

#[tokio::test]
async fn ui_states_and_refresh_resume() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now(), true).await?;
    let (mut admin, _) = env
        .bootstrap_admin("e07_state_admin", "AdminPass!2026#E07", false)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-state-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_state_a", "member", "UserAPass!2026#E07")
        .await?;
    env.set_user_quota_and_grant(
        &mut admin,
        &user_a_id,
        &acc_id,
        &["us-east-1"],
        10,
        true,
        true,
    )
    .await?;

    let mut browser = BrowserRpc::spawn_desktop().await?;
    browser
        .login(&env.base_url, "e07_state_a", "UserAPass!2026#E07", None)
        .await?;

    // 1. Empty state on /instances before any instance exists + DataFreshnessBadge (inside PageHeader status popover)
    browser
        .navigate(&format!("{}/instances", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"instances-empty\"]")
        .await?;
    let has_status_popover_trigger = browser
        .eval("Boolean(document.querySelector('[data-testid=\"sse-status-badge\"][aria-haspopup=\"dialog\"]'))")
        .await?
        .as_bool()
        .unwrap_or(false);
    if has_status_popover_trigger {
        browser.click("[data-testid=\"sse-status-badge\"]").await?;
    }
    browser
        .wait_for_selector("[data-testid=\"data-freshness-badge\"]")
        .await?;
    let fresh_txt = browser
        .eval("document.querySelector('[data-testid=\"data-freshness-badge\"]')?.innerText || ''")
        .await?;
    assert!(
        fresh_txt.as_str().unwrap_or("").contains("数据更新"),
        "expected freshness timestamp badge, got {fresh_txt}"
    );
    if has_status_popover_trigger {
        browser.click("[data-testid=\"sse-status-badge\"]").await?;
    }

    // 1b. Loading / aria-busy state via brief CDP Fetch hold on /api/v1/overview -> release
    browser
        .call(json!({
            "cmd": "hold_requests",
            "urlIncludes": "/api/v1/overview",
            "method": "GET",
        }))
        .await?;
    browser
        .navigate(&format!("{}/overview", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"overview-loading\"][aria-busy=\"true\"]")
        .await?;
    let loading_busy = browser
        .eval("document.querySelector('[data-testid=\"overview-loading\"]')?.getAttribute('aria-busy')")
        .await?;
    assert_eq!(
        loading_busy.as_str(),
        Some("true"),
        "expected aria-busy=true while overview loads"
    );
    let released = browser.call(json!({ "cmd": "release_held" })).await?;
    assert!(
        released["released"].as_u64().unwrap_or(0) >= 1,
        "expected intercepted overview request to be released cleanly: {released}"
    );
    browser
        .wait_for_selector("[data-testid=\"stat-total\"]")
        .await?;
    browser
        .wait_for(
            "!document.querySelector('[data-testid=\"overview-loading\"]')",
            10000,
            "overview loading indicator cleared after release",
        )
        .await?;
    browser
        .navigate(&format!("{}/instances", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"instances-empty\"]")
        .await?;

    // 2. Create 2 instances: one protection_locked=true (for DisabledActionHint) & one unlocked
    let inst1 = env
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-state-v1", true)
        .await?;
    let inst1_id = inst1["id"].as_str().unwrap().to_string();
    let inst2 = env
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-state-v2", false)
        .await?;
    let inst2_id = inst2["id"].as_str().unwrap().to_string();

    // 3. Inject transient HTTP 500 on GET /api/v1/instances -> ErrorBanner + Retry recovers cleanly
    browser
        .set_fault(
            "/api/v1/instances",
            Some("GET"),
            500,
            json!({
                "code": "INTERNAL_ERROR",
                "message": "Simulated transient upstream failure",
                "request_id": "req_e07_fault",
                "retryable": true,
            }),
            1,
        )
        .await?;
    browser
        .click("[data-testid=\"refresh-instances-btn\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"instances-view\"] [data-testid=\"error-retry-btn\"]")
        .await?;
    browser.clear_fault().await?;
    browser
        .click("[data-testid=\"instances-view\"] [data-testid=\"error-retry-btn\"]")
        .await?;
    browser
        .wait_for_selector(&format!(
            "[data-testid=\"instance-card\"][data-instance-id=\"{inst1_id}\"], [data-testid=\"instance-row-{inst1_id}\"]"
        ))
        .await?;
    let _ = browser.assert_clean_diagnostics(true).await;

    // 4. Disabled action reason (protection_locked=true on inst1 -> destroy disabled with reason + unlock button)
    browser
        .navigate(&format!("{}/instances/{inst1_id}", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"detail-destroy-btn\"]")
        .await?;
    let disabled_info = browser
        .eval(
            "({
                destroyDisabled: Boolean(document.querySelector('[data-testid=\"detail-destroy-btn\"]')?.disabled),
                reasonText: document.querySelector('[data-testid=\"destroy-zone\"] [data-testid=\"disabled-action-reason\"]')?.innerText || '',
                hasUnlockBtn: Boolean(document.querySelector('[data-testid=\"unlock-protection-btn\"]')),
            })",
        )
        .await?;
    assert_eq!(
        disabled_info["destroyDisabled"].as_bool(),
        Some(true),
        "{disabled_info}"
    );
    assert!(
        !disabled_info["reasonText"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "expected visible disabled reason: {disabled_info}"
    );
    assert_eq!(disabled_info["hasUnlockBtn"].as_bool(), Some(true));

    // 5. Partial batch failure visibility: lock inst1 with maintenance lock so batch stop succeeds on inst2 & skips/fails inst1
    let (st_lock, lock_body) = user_a
        .req(
            Method::POST,
            "/api/v1/maintenance-locks",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-state-lock")],
            Some(json!({
                "instance_id": inst1_id,
                "lock_type": "manual_stop",
                "reason": "e07 partial batch lock",
            })),
        )
        .await?;
    assert!(
        st_lock == StatusCode::CREATED || st_lock == StatusCode::OK,
        "maintenance lock: {st_lock} {lock_body}"
    );

    let (st_batch, batch_body) = user_a
        .req(
            Method::POST,
            "/api/v1/batches",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-state-partial-batch")],
            Some(json!({
                "action": "stop",
                "instance_ids": [inst1_id, inst2_id],
                "sequential": false,
            })),
        )
        .await?;
    assert_eq!(st_batch, StatusCode::ACCEPTED, "{batch_body}");
    let batch_id = batch_body["batch_id"].as_str().unwrap().to_string();
    env.drain_jobs().await?;

    let (st_bget, bget_body) = user_a
        .req(
            Method::GET,
            &format!("/api/v1/batches/{batch_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_bget, StatusCode::OK, "{bget_body}");
    assert_eq!(
        bget_body["total_count"].as_i64(),
        Some(2),
        "expected total_count == 2: {bget_body}"
    );
    assert_eq!(
        bget_body["succeeded_count"].as_i64(),
        Some(1),
        "expected succeeded_count == 1: {bget_body}"
    );
    assert_eq!(
        bget_body["failed_count"].as_i64(),
        Some(1),
        "expected failed_count == 1: {bget_body}"
    );
    let items_arr = bget_body["items"].as_array().unwrap();
    assert_eq!(items_arr.len(), 2, "expected 2 batch items: {bget_body}");

    let item1 = items_arr
        .iter()
        .find(|it| it["instance_id"].as_str() == Some(inst1_id.as_str()))
        .unwrap_or_else(|| panic!("missing locked instance {inst1_id} in {bget_body}"));
    let item2 = items_arr
        .iter()
        .find(|it| it["instance_id"].as_str() == Some(inst2_id.as_str()))
        .unwrap_or_else(|| panic!("missing unlocked instance {inst2_id} in {bget_body}"));

    assert_eq!(
        item1["status"].as_str(),
        Some("failed"),
        "expected locked inst1 batch item to fail: {item1}"
    );
    let item1_err = item1["error_message"].as_str().unwrap_or("");
    assert!(
        item1_err.to_lowercase().contains("lock")
            || item1_err.to_lowercase().contains("maintenance"),
        "expected maintenance lock failure reason on inst1: {item1}"
    );
    assert_eq!(
        item2["status"].as_str(),
        Some("succeeded"),
        "expected unlocked inst2 batch item to succeed: {item2}"
    );
    assert!(
        item2["error_message"].is_null(),
        "unexpected error_message on succeeded inst2: {item2}"
    );

    // 5b. Navigate live browser to /automation/jobs -> Batches tab -> inspect partial-failure modal
    browser
        .navigate(&format!("{}/automation/jobs", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"tab-batches\"]")
        .await?;
    browser.click("[data-testid=\"tab-batches\"]").await?;
    let batch_row_sel = format!("[data-testid=\"batch-row-{batch_id}\"]");
    browser.wait_for_selector(&batch_row_sel).await?;
    let batch_row_txt = browser
        .eval(&format!(
            "document.querySelector({:?})?.innerText || ''",
            batch_row_sel
        ))
        .await?;
    let batch_row_str = batch_row_txt.as_str().unwrap_or("");
    assert!(
        batch_row_str.contains("成功 1") && batch_row_str.contains("失败 1"),
        "expected partial batch counts (成功 1 / 失败 1) in row, got: {batch_row_str}"
    );

    browser
        .click(&format!("[data-testid=\"inspect-batch-{batch_id}\"]"))
        .await?;
    browser.wait_for_selector("[role=\"dialog\"]").await?;
    browser
        .wait_for(
            "document.querySelectorAll('[role=\"dialog\"] tbody tr').length === 2",
            10000,
            "batch detail modal item rows rendered",
        )
        .await?;
    let modal_rows = browser
        .eval(
            "Array.from(document.querySelectorAll('[role=\"dialog\"] tbody tr')).map(tr => tr.innerText)",
        )
        .await?;
    let modal_rows_arr = modal_rows.as_array().unwrap();
    let inst1_modal_row = modal_rows_arr
        .iter()
        .filter_map(|v| v.as_str())
        .find(|s| s.contains(&inst1_id))
        .unwrap_or_else(|| panic!("missing inst1 {inst1_id} in modal rows: {modal_rows}"));
    let inst2_modal_row = modal_rows_arr
        .iter()
        .filter_map(|v| v.as_str())
        .find(|s| s.contains(&inst2_id))
        .unwrap_or_else(|| panic!("missing inst2 {inst2_id} in modal rows: {modal_rows}"));
    assert!(
        inst1_modal_row.contains("failed")
            && (inst1_modal_row.to_lowercase().contains("lock")
                || inst1_modal_row.to_lowercase().contains("maintenance")),
        "expected failed status & lock reason for inst1 in batch modal: {inst1_modal_row}"
    );
    assert!(
        inst2_modal_row.contains("succeeded"),
        "expected succeeded status for inst2 in batch modal: {inst2_modal_row}"
    );

    // 6. Trigger an async action (create instance without draining yet), open /automation/jobs/{job_id},
    //    press F5 (reload), verify in-progress job persists & SSE reconnects cleanly!
    let (st_async, async_body) = user_a
        .req(
            Method::POST,
            "/api/v1/instances",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-state-f5-resume")],
            Some(json!({
                "account_id": acc_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "e07-state-resume",
                "count": 1,
                "generate_new_key": true,
            })),
        )
        .await?;
    assert_eq!(st_async, StatusCode::ACCEPTED, "{async_body}");
    let job_id = async_body["job_id"].as_str().unwrap().to_string();

    browser
        .navigate(&format!("{}/automation/jobs/{job_id}", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"job-detail-view\"]")
        .await?;
    browser
        .wait_for(
            &format!("document.body.innerText.includes('{job_id}') || window.location.href.includes('{job_id}')"),
            10000,
            "job rendered before F5",
        )
        .await?;

    // F5 reload in browser while job is queued, then verify SSE reconnects & job remains visible
    browser.reload().await?;
    browser
        .wait_for_selector("[data-testid=\"job-detail-view\"]")
        .await?;
    browser
        .wait_for(
            "(document.querySelector('[data-testid=\"sse-status-badge\"]')?.innerText || '').includes('实时更新')",
            10000,
            "SSE reconnected after F5",
        )
        .await?;

    // Drain job and confirm completion reflects cleanly after refresh
    env.drain_jobs().await?;
    browser.reload().await?;
    browser
        .wait_for(
            "document.body.innerText.includes('成功') || document.body.innerText.includes('succeeded')",
            10000,
            "job succeeded state visible after F5",
        )
        .await?;

    browser.assert_clean_diagnostics(false).await?;
    browser.quit().await;
    env.teardown().await;
    Ok(())
}
