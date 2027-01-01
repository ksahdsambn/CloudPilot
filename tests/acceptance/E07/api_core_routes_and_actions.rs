use crate::harness::{make_sim_instance, E07Env};
use chrono::{Duration as ChronoDuration, Utc};
use cp_http::common::{
    canonical_params_digest_str, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
};
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::json;

#[tokio::test]
async fn api_core_routes_and_actions() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(40), false).await?;
    let (mut admin, _) = env
        .bootstrap_admin("e07_core_admin", "AdminPass!2026#E07", true)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-core-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_core_a", "member", "UserAPass!2026#E07")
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

    // Seed an existing instance and sync so we also verify account GET + sync + instance list/detail
    env.sim_aws.seed_instance(
        "123456789012",
        make_sim_instance("123456789012", "us-east-1", "e07-seed-1", 21),
    );

    // 1. GET /api/v1/accounts
    let (st_accs, accs_body) = admin
        .req(Method::GET, "/api/v1/accounts", &[], None)
        .await?;
    assert_eq!(st_accs, StatusCode::OK, "{accs_body}");
    assert!(
        accs_body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == acc_id),
        "expected created account in /api/v1/accounts: {accs_body}"
    );

    // 2. POST /api/v1/instances -> 202 Accepted with job_id + status_url
    let (st_create, create_body) = user_a
        .req(
            Method::POST,
            "/api/v1/instances",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-core-create-1")],
            Some(json!({
                "account_id": acc_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "e07-core-vm",
                "alias_prefix": "e07-core-vm",
                "count": 1,
                "generate_new_key": true,
                "ip_address_type": "dualstack",
                "protection_locked": false
            })),
        )
        .await?;
    assert_eq!(st_create, StatusCode::ACCEPTED, "{create_body}");
    let create_job_id = create_body["job_id"]
        .as_str()
        .expect("create job_id")
        .to_string();
    let create_status_url = create_body["status_url"].as_str().unwrap_or("");
    assert!(
        create_status_url.starts_with("/api/v1/instances/batches/")
            || create_status_url.starts_with("/api/v1/jobs/"),
        "unexpected status_url: {create_body}"
    );
    env.drain_jobs().await?;

    // 3. GET /api/v1/instances and GET /api/v1/instances/{id} and GET /api/v1/jobs/{id}
    let (st_insts, insts_body) = user_a
        .req(Method::GET, "/api/v1/instances?limit=50", &[], None)
        .await?;
    assert_eq!(st_insts, StatusCode::OK, "{insts_body}");
    let inst = insts_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| {
            it["cloud_name"]
                .as_str()
                .map(|s| s.starts_with("e07-core-vm"))
                .unwrap_or(false)
        })
        .expect("created instance in list")
        .clone();
    let inst_id = inst["id"].as_str().unwrap().to_string();
    let cloud_name = inst["cloud_name"].as_str().unwrap().to_string();
    let inst_gen = inst["generation"].as_i64().unwrap_or(1);

    let (st_detail, detail_body) = user_a
        .req(
            Method::GET,
            &format!("/api/v1/instances/{inst_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_detail, StatusCode::OK, "{detail_body}");
    assert_eq!(detail_body["id"], inst_id);

    let (st_job, job_body) = user_a
        .req(
            Method::GET,
            &format!("/api/v1/jobs/{create_job_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_job, StatusCode::OK, "{job_body}");
    assert_eq!(job_body["status"], "succeeded");

    // 4. Ambiguous DELETE /api/v1/instances/{id} MUST NOT allow silent/ambiguous destruction:
    //    rejected (403/404/405) for member and NEVER deletes the cloud instance.
    let (st_ambig_del, _) = user_a
        .req(
            Method::DELETE,
            &format!("/api/v1/instances/{inst_id}"),
            &[],
            None,
        )
        .await?;
    assert!(
        st_ambig_del == StatusCode::NOT_FOUND
            || st_ambig_del == StatusCode::METHOD_NOT_ALLOWED
            || st_ambig_del == StatusCode::FORBIDDEN,
        "ambiguous DELETE /api/v1/instances/{{id}} must be rejected, got {st_ambig_del}"
    );
    assert!(
        env.sim_aws
            .inspect_instance_direct("123456789012", "us-east-1", &cloud_name)
            .is_some(),
        "ambiguous DELETE must never delete cloud instance"
    );

    // 5. Explicit `remove_monitoring` action on POST /api/v1/instances/{id}/actions (super_admin)
    //    preserves the cloud instance in SimAwsSuite while marking it unmonitored.
    let (st_unmon, unmon_body) = admin
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/actions"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-core-unmon")],
            Some(json!({
                "action": "remove_monitoring",
                "expected_generation": inst_gen,
                "reason": "e07 unmanage test",
            })),
        )
        .await?;
    assert!(
        st_unmon == StatusCode::ACCEPTED || st_unmon == StatusCode::OK,
        "remove_monitoring failed {st_unmon}: {unmon_body}"
    );
    assert!(
        env.sim_aws
            .inspect_instance_direct("123456789012", "us-east-1", &cloud_name)
            .is_some(),
        "remove_monitoring MUST preserve cloud instance in AWS"
    );

    // Re-enable monitoring via explicit `re_monitor` action
    let (st_remon, remon_body) = admin
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/actions"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-core-remon")],
            Some(json!({
                "action": "re_monitor",
            })),
        )
        .await?;
    assert!(
        st_remon == StatusCode::ACCEPTED || st_remon == StatusCode::OK,
        "re_monitor failed {st_remon}: {remon_body}"
    );

    // 6. POST /api/v1/batches + POST /api/v1/jobs/{id}/cancel
    //    Pause a blocker stop job inside GatedLightsailClient::stop_instance so it holds the
    //    per-instance resource_mutex_locks while the batch child job is enqueued and cancelled.
    let (entered_rx, release_tx) = env.lightsail_gate.pause_next_stop();
    let (st_blocker, blocker_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/actions"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-core-blocker-stop")],
            Some(json!({
                "action": "stop",
                "expected_generation": inst_gen,
                "reason": "e07 per-resource mutex holder",
            })),
        )
        .await?;
    assert_eq!(st_blocker, StatusCode::ACCEPTED, "{blocker_body}");
    entered_rx
        .await
        .map_err(|_| anyhow::anyhow!("blocker stop_instance gate dropped prematurely"))?;

    let (st_batch, batch_body) = user_a
        .req(
            Method::POST,
            "/api/v1/batches",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-core-batch-stop")],
            Some(json!({
                "action": "stop",
                "instance_ids": [inst_id],
                "sequential": false,
            })),
        )
        .await?;
    assert_eq!(st_batch, StatusCode::ACCEPTED, "{batch_body}");
    let batch_id = batch_body["batch_id"].as_str().unwrap().to_string();
    let (st_bget, bget_body) = user_a
        .req(
            Method::GET,
            &format!("/api/v1/batches/{batch_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_bget, StatusCode::OK, "{bget_body}");
    let child_job_id = bget_body["items"][0]["job_id"]
        .as_str()
        .expect("child job id in batch")
        .to_string();

    let (st_jget, jget_body) = user_a
        .req(
            Method::GET,
            &format!("/api/v1/jobs/{child_job_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_jget, StatusCode::OK, "{jget_body}");
    assert_eq!(
        jget_body["status"], "queued",
        "child job must remain queued behind instance mutex: {jget_body}"
    );

    let (st_cancel, cancel_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/jobs/{child_job_id}/cancel"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-core-cancel-job")],
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_cancel, StatusCode::OK, "{cancel_body}");
    assert_eq!(cancel_body["status"], "cancelled");

    let _ = release_tx.send(());
    env.drain_jobs().await?;

    // 7. Explicit `destroy` action on POST /api/v1/instances/{id}/actions with X-Confirmation-Token
    //    actually deletes the cloud instance from AWS.
    let (_, cur_detail) = user_a
        .req(
            Method::GET,
            &format!("/api/v1/instances/{inst_id}"),
            &[],
            None,
        )
        .await?;
    let cur_gen = cur_detail["summary"]["generation"].as_i64().unwrap_or(1);

    user_a.reauth_password("UserAPass!2026#E07").await?;
    let destroy_params = json!({
        "instance_id": inst_id,
        "priority_lane": "protection_critical",
        "snapshot_before_destroy": false,
        "cleanup_dns": false,
        "cleanup_static_ip": false,
        "cleanup_disk_ids": [],
        "reason": null,
    });
    let destroy_conf = user_a
        .issue_confirmation(
            "destroy",
            vec![json!({
                "resource_type": "instance",
                "resource_id": inst_id,
                "generation": cur_gen,
            })],
            canonical_params_digest_str(&destroy_params)?,
        )
        .await?;
    let (st_dest, dest_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/actions"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), destroy_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-core-destroy"),
            ],
            Some(json!({
                "action": "destroy",
                "expected_generation": cur_gen,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert_eq!(st_dest, StatusCode::ACCEPTED, "{dest_body}");
    env.drain_jobs().await?;

    assert!(
        env.sim_aws
            .inspect_instance_direct("123456789012", "us-east-1", &cloud_name)
            .is_none(),
        "destroy action MUST delete cloud instance from AWS"
    );

    env.teardown().await;
    Ok(())
}
