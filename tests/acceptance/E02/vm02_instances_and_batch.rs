use crate::harness::{enum_str, E02Env};
use cp_core::{
    InstancePlatform, InstancePowerState, IpAddressType, ResourceGenerationRef, ResourceKind,
};
use cp_jobs::jobs::JobWorker;
use cp_sim::reqwest::Method;
use cp_sim::{FaultTarget, SimFault};
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn d02_vm02_filter_detail_and_reboot_vs_stop_start() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    let inst1 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-vm02-1",
            "alpha-prod",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.21"),
            vec!["2001:db8::21"],
            false,
            None,
        )
        .await?;
    let inst2 = env
        .seed_instance(
            env.user_a_id,
            "us-west-2",
            "e02-vm02-2",
            "beta-stage",
            InstancePlatform::Linux,
            InstancePowerState::Stopped,
            IpAddressType::Dualstack,
            Some("198.51.100.22"),
            vec![],
            false,
            None,
        )
        .await?;
    let inst3 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-vm02-3",
            "gamma-prod",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.23"),
            vec![],
            false,
            None,
        )
        .await?;

    // Set tags & expires_at via DB/PATCH.
    let _ = env
        .send_bearer(
            Method::PATCH,
            &format!("/api/v1/instances/{}", inst1.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-vm02-tag-1")],
            Some(&json!({ "tags": { "env": "prod" } })),
        )
        .await?;
    let _ = env
        .send_bearer(
            Method::PATCH,
            &format!("/api/v1/instances/{}", inst2.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-vm02-tag-2")],
            Some(&json!({ "tags": { "env": "staging" } })),
        )
        .await?;
    let _ = env
        .send_bearer(
            Method::PATCH,
            &format!("/api/v1/instances/{}", inst3.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-vm02-tag-3")],
            Some(&json!({ "tags": { "env": "prod" } })),
        )
        .await?;

    // 1. Multi-dimensional filter, sort, pagination.
    let filtered = env
        .send_bearer(
            Method::GET,
            "/api/v1/instances?region=us-east-1&state=running&tag=env:prod&limit=1&sort_by=alias&sort_dir=asc",
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(filtered.status, 200, "{}", filtered.body);
    let fj = filtered.json()?;
    assert_eq!(fj["items"].as_array().expect("items").len(), 1);
    assert_eq!(fj["items"][0]["id"], inst1.0.to_string());
    assert!(fj["pagination"]["total_count"].as_i64().unwrap_or(0) >= 2);

    let by_ip = env
        .send_bearer(
            Method::GET,
            "/api/v1/instances?ip=198.51.100.22",
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(by_ip.status, 200);
    let bij = by_ip.json()?;
    assert_eq!(bij["items"].as_array().expect("items").len(), 1);
    assert_eq!(bij["items"][0]["id"], inst2.0.to_string());

    // 2. Detail fields check.
    let detail = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}", inst1.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(detail.status, 200, "{}", detail.body);
    let dj = detail.json()?;
    assert_eq!(dj["id"], inst1.0.to_string());
    assert_eq!(dj["account_id"], env.account_id.0.to_string());
    assert_eq!(dj["region"], "us-east-1");
    assert_eq!(dj["public_ipv4"], "198.51.100.21");
    assert!(dj["last_synced_at"].as_str().is_some());
    assert!(dj["recent_jobs"].is_array());

    // 3. RebootInstance vs Stop+Start separation.
    env.aws.clear_recorded_calls();
    let reboot_resp = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/reboot", inst1.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-vm02-reboot-1")],
            Some(&json!({})),
        )
        .await?;
    assert_eq!(reboot_resp.status, 202, "{}", reboot_resp.body);
    env.drain_jobs().await?;
    let reboot_calls = env.aws.recorded_calls();
    assert!(reboot_calls.iter().any(|c| c.operation == "RebootInstance"));
    assert!(!reboot_calls
        .iter()
        .any(|c| c.operation == "StopInstance" || c.operation == "StartInstance"));

    env.aws.clear_recorded_calls();
    let stop_resp = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/stop", inst1.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-vm02-stop-1")],
            Some(&json!({})),
        )
        .await?;
    assert_eq!(stop_resp.status, 202, "{}", stop_resp.body);
    env.drain_jobs().await?;
    let stop_calls = env.aws.recorded_calls();
    assert!(stop_calls.iter().any(|c| c.operation == "StopInstance"));
    assert!(!stop_calls
        .iter()
        .any(|c| c.operation == "RebootInstance" || c.operation == "StartInstance"));

    env.aws.clear_recorded_calls();
    let start_resp = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/start", inst1.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-vm02-start-1")],
            Some(&json!({})),
        )
        .await?;
    assert_eq!(start_resp.status, 202, "{}", start_resp.body);
    env.drain_jobs().await?;
    let start_calls = env.aws.recorded_calls();
    assert!(start_calls.iter().any(|c| c.operation == "StartInstance"));
    assert!(!start_calls
        .iter()
        .any(|c| c.operation == "RebootInstance" || c.operation == "StopInstance"));

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d02_vm02_batch_preview_confirm_cancel_retry_export() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    let inst_prot = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-b-prot",
            "protected",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.30"),
            vec![],
            false,
            None,
        )
        .await?;
    // Enable destroy protection on inst_prot (super_admin protected toggle).
    let prot_patch = env
        .send_bearer(
            Method::PATCH,
            &format!("/api/v1/instances/{}", inst_prot.0),
            &env.admin_token,
            &[("Idempotency-Key", "e02-b-prot-patch")],
            Some(&json!({ "protection_locked": true })),
        )
        .await?;
    assert_eq!(prot_patch.status, 200, "{}", prot_patch.body);

    let inst1 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-b-inst1",
            "b-1",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.31"),
            vec![],
            false,
            None,
        )
        .await?;
    let inst2 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-b-inst2",
            "b-2",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.32"),
            vec![],
            false,
            None,
        )
        .await?;
    let inst3 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-b-inst3",
            "b-3",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.33"),
            vec![],
            false,
            None,
        )
        .await?;

    // 1. Preview batch destroy: 4 selected, 3 eligible, 1 protected ineligible.
    let preview = env
        .send_bearer(
            Method::POST,
            "/api/v1/batches/preview",
            &env.user_a_token,
            &[],
            Some(&json!({
                "action": "destroy",
                "instance_ids": [
                    inst_prot.0.to_string(),
                    inst1.0.to_string(),
                    inst2.0.to_string(),
                    inst3.0.to_string()
                ]
            })),
        )
        .await?;
    assert_eq!(preview.status, 200, "{}", preview.body);
    let pj = preview.json()?;
    assert_eq!(pj["total_count"], 4);
    assert_eq!(pj["eligible_count"], 3);
    let prot_target = pj["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .find(|t| t["instance_id"] == inst_prot.0.to_string())
        .expect("protected target");
    assert_eq!(prot_target["eligible"], false);
    assert!(prot_target["ineligible_reason"].as_str().is_some());

    // 2. High-risk destroy batch without target confirmation is rejected.
    let (cookie, _) = env
        .login_session("user_a_e02", &env.user_a_password)
        .await?;
    env.reauth_session(&cookie, &env.user_a_password).await?;
    let unconfirmed = env
        .send_cookie(
            Method::POST,
            "/api/v1/batches",
            &cookie,
            &[("Idempotency-Key", "e02-b-destroy-noconf")],
            Some(&json!({
                "action": "destroy",
                "instance_ids": [inst1.0.to_string(), inst2.0.to_string(), inst3.0.to_string()],
                "sequential": true
            })),
        )
        .await?;
    assert!(
        matches!(unconfirmed.status, 403 | 428 | 400),
        "expected unconfirmed destroy rejection, got {} {}",
        unconfirmed.status,
        unconfirmed.body
    );

    // Confirm token bound to wrong target count (only 2 instead of 3) is also rejected.
    let wrong_params = cp_core::vectors::canonical_params_digest(&json!({
        "action": "destroy",
        "params": {},
        "sequential": true
    }))?;
    let wrong_conf = env
        .issue_confirm(
            &env.user_a_token,
            "destroy",
            vec![
                ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: inst1.0.to_string(),
                    generation: 1,
                },
                ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: inst2.0.to_string(),
                    generation: 1,
                },
            ],
            &wrong_params,
        )
        .await?;
    let mismatch_submit = env
        .send_cookie(
            Method::POST,
            "/api/v1/batches",
            &cookie,
            &[
                ("Idempotency-Key", "e02-b-destroy-mismatch"),
                ("X-Confirmation-Token", &wrong_conf),
            ],
            Some(&json!({
                "action": "destroy",
                "instance_ids": [inst1.0.to_string(), inst2.0.to_string(), inst3.0.to_string()],
                "sequential": true
            })),
        )
        .await?;
    assert!(
        matches!(mismatch_submit.status, 403 | 409 | 422),
        "expected target count confirmation mismatch rejection, got {} {}",
        mismatch_submit.status,
        mismatch_submit.body
    );

    // 3. Submit sequential stop batch: inst1 succeeds, inst2 fails, inst3 cancelled while pending, retry only inst2.
    env.aws.inject_scoped_fault(
        FaultTarget::operation("StopInstance")
            .with_region("us-east-1")
            .with_target("e02-b-inst2"),
        SimFault::AccessDenied,
    );
    let batch_create = env
        .send_bearer(
            Method::POST,
            "/api/v1/batches",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-b-stop-3")],
            Some(&json!({
                "action": "stop",
                "instance_ids": [inst1.0.to_string(), inst2.0.to_string(), inst3.0.to_string()],
                "sequential": true
            })),
        )
        .await?;
    assert_eq!(batch_create.status, 202, "{}", batch_create.body);
    let batch_id = batch_create.json()?["batch_id"]
        .as_str()
        .expect("batch_id")
        .to_string();

    let services = env.services();
    let worker = JobWorker::new(
        "e02-b-worker",
        services.job_queue.clone(),
        Arc::clone(&services.job_executor),
    )
    .with_lightsail(env.aws.clone());

    // Execute item #1 (inst1 succeeds) and item #2 (inst2 fails).
    assert!(worker.run_once(&env.shutdown).await?);
    assert!(worker.run_once(&env.shutdown).await?);

    // Cancel pending item #3 before worker runs it.
    let cancel_resp = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/batches/{batch_id}/cancel-pending"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-b-cancel-pending")],
            Some(&json!({})),
        )
        .await?;
    assert_eq!(cancel_resp.status, 200, "{}", cancel_resp.body);
    let cj = cancel_resp.json()?;
    assert_eq!(cj["cancelled_count"], 1);

    // Retry ONLY failed item (inst2). Clear recorded calls first to verify inst1 is NOT re-executed.
    env.aws.clear_recorded_calls();
    let retry_resp = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/batches/{batch_id}/retry-failed"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-b-retry-failed")],
            Some(&json!({})),
        )
        .await?;
    assert_eq!(retry_resp.status, 202, "{}", retry_resp.body);
    let drained = env.drain_jobs().await?;
    assert_eq!(drained, 1, "only the 1 failed item should execute on retry");

    let stop_targets: Vec<String> = env
        .aws
        .recorded_calls()
        .into_iter()
        .filter(|c| c.operation == "StopInstance")
        .map(|c| c.target)
        .collect();
    assert_eq!(stop_targets, vec!["e02-b-inst2".to_string()]);

    // Export batch results and verify redacted/clean output.
    let export_resp = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/batches/{batch_id}/export"),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(export_resp.status, 200, "{}", export_resp.body);
    assert!(export_resp
        .body
        .contains("instance_id,job_id,status,error_message"));
    assert!(export_resp.body.contains("succeeded"));
    assert!(export_resp.body.contains("cancelled"));
    assert!(!export_resp.body.contains("UserAPass"));
    assert!(!export_resp.body.contains(&env.user_a_token));

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d02_vm02_target_mutex_and_replay_dedup() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    let inst_a = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-mutex-a",
            "mutex-a",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.40"),
            vec![],
            false,
            None,
        )
        .await?;

    // 1. Replay identical reboot request with same Idempotency-Key 5 times -> 1 cloud call.
    env.aws.clear_recorded_calls();
    let mut job_ids = Vec::new();
    for i in 0..5 {
        let resp = env
            .send_bearer(
                Method::POST,
                &format!("/api/v1/instances/{}/reboot", inst_a.0),
                &env.user_a_token,
                &[("Idempotency-Key", "e02-vm02-replay-5x")],
                Some(&json!({})),
            )
            .await?;
        assert_eq!(resp.status, 202, "attempt {i}: {}", resp.body);
        if i > 0 {
            assert_eq!(
                resp.headers
                    .get("x-idempotency-replayed")
                    .map(String::as_str),
                Some("true")
            );
        }
        job_ids.push(
            resp.json()?["job_id"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        );
    }
    assert!(job_ids.windows(2).all(|w| w[0] == w[1]));

    let executed = env.drain_jobs().await?;
    assert_eq!(executed, 1);
    let reboot_count = env
        .aws
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "RebootInstance")
        .count();
    assert_eq!(reboot_count, 1);

    // 2. Concurrent distinct mutations against inst_a -> strictly serialized/mutually exclusive.
    let reboot_path = format!("/api/v1/instances/{}/reboot", inst_a.0);
    let stop_path = format!("/api/v1/instances/{}/stop", inst_a.0);
    let empty_body = json!({});
    let (r1, r2) = tokio::join!(
        env.send_bearer(
            Method::POST,
            &reboot_path,
            &env.user_a_token,
            &[("Idempotency-Key", "e02-concurrent-1")],
            Some(&empty_body),
        ),
        env.send_bearer(
            Method::POST,
            &stop_path,
            &env.user_a_token,
            &[("Idempotency-Key", "e02-concurrent-2")],
            Some(&empty_body),
        )
    );
    let r1 = r1?;
    let r2 = r2?;
    let statuses = [r1.status, r2.status];
    assert!(
        statuses.contains(&202),
        "at least one concurrent mutation must be accepted: {statuses:?}"
    );
    // Drain jobs cleanly with zero races; verify DB & AWS state match.
    env.drain_jobs().await?;
    let aws_inst = env
        .aws
        .inspect_instance_direct(&env.aws_account_id.0, "us-east-1", "e02-mutex-a")
        .expect("aws instance");
    let db_state: String = sqlx::query_scalar("SELECT power_state FROM instances WHERE id = $1")
        .bind(inst_a.0)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(db_state, enum_str(&aws_inst.state));

    env.cleanup().await;
    Ok(())
}
