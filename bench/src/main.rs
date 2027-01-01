//! `cp-bench` CLI entrypoint for CloudPilot `PERF-01` seed generation,
//! mixed workload execution, 5-second resource/queue sampling, and threshold evaluation.

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use cp_bench::core::{
    compute_rss_growth_24h_vs_2h, evaluate_perf_01, parse_and_validate_clock, BenchMode,
    PerfMetricsInput, ScaleConfig, SeedPlan, DEFAULT_FIXED_CLOCK_UTC,
};
use cp_bench::sampler::{
    load_samples_jsonl, run_sampler_loop, SamplerConfig, SamplerSummary, WorkloadLiveCounters,
};
use cp_bench::seeder::{execute_seed, read_manifest_file, write_manifest_file, SeedOptions};
use cp_bench::workload::{run_workload, AuthMode, WorkloadConfig, WorkloadExecutionReport};
use cp_core::Clock;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliMode {
    Smoke,
    Full,
}

impl From<CliMode> for BenchMode {
    fn from(m: CliMode) -> Self {
        match m {
            CliMode::Smoke => Self::Smoke,
            CliMode::Full => Self::Full,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliAuthMode {
    BearerToken,
    SessionCookie,
}

impl From<CliAuthMode> for AuthMode {
    fn from(m: CliAuthMode) -> Self {
        match m {
            CliAuthMode::BearerToken => Self::BearerToken,
            CliAuthMode::SessionCookie => Self::SessionCookie,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "cp-bench",
    version,
    about = "CloudPilot PERF-01 deterministic seeder, workload generator, 5s sampler, and evaluator"
)]
struct Cli {
    #[arg(long, value_enum, default_value_t = CliMode::Full)]
    mode: CliMode,
    #[arg(long, default_value_t = 20261231)]
    seed: u64,
    #[arg(long, default_value = DEFAULT_FIXED_CLOCK_UTC)]
    clock: String,
    #[arg(long)]
    run_id: Option<String>,
    #[arg(long)]
    artifacts_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate deterministic seeded data in PostgreSQL (and write manifest.json)
    Seed(SeedArgs),
    /// Run full or smoke benchmark (optional seed + workload + 5s sampler + PERF-01 evaluator)
    Run(RunArgs),
    /// Run standalone 5-second resource & queue sampler (for detached 24h daemon mode)
    Sample(SampleArgs),
    /// Evaluate PERF-01 thresholds from saved workload/sample artifacts
    Evaluate(EvaluateArgs),
}

#[derive(Args, Debug, Clone)]
struct SeedArgs {
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,
    #[arg(long, env = "CP_BENCH_RUN_MIGRATIONS")]
    run_migrations: bool,
    #[arg(long, env = "CP_BENCH_CLEAN")]
    clean: bool,
    #[arg(long, default_value_t = 5000)]
    batch_size: usize,
    #[arg(long)]
    manifest_out: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args, Debug, Clone)]
struct RunArgs {
    #[arg(long, env = "CP_BASE_URL")]
    base_url: Option<String>,
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,
    #[arg(long, env = "CP_BENCH_SEED_FIRST")]
    seed_first: bool,
    #[arg(long)]
    run_migrations: bool,
    #[arg(long)]
    clean: bool,
    #[arg(long)]
    manifest: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = CliAuthMode::BearerToken)]
    auth_mode: CliAuthMode,
    #[arg(long)]
    sessions: Option<usize>,
    #[arg(long)]
    read_rps: Option<f64>,
    #[arg(long)]
    action_rps: Option<f64>,
    #[arg(long, env = "CP_BENCH_WARMUP_SECS")]
    warmup_secs: Option<u64>,
    #[arg(long, env = "CP_BENCH_STEADY_SECS")]
    steady_secs: Option<u64>,
    #[arg(long, env = "CP_BENCH_ROUNDS")]
    rounds: Option<usize>,
    #[arg(long)]
    soak_24h: bool,
    #[arg(long, default_value_t = 10_000)]
    request_timeout_ms: u64,
    #[arg(long)]
    target_pid: Option<u32>,
    #[arg(long)]
    target_process_name: Option<String>,
    #[arg(long)]
    postgres_pid: Option<u32>,
    #[arg(long, default_value_t = 5)]
    sample_interval_secs: u64,
    #[arg(long, default_value_t = 12)]
    heartbeat_every_samples: usize,
    #[arg(long)]
    collection_round_secs: Option<f64>,
    #[arg(long)]
    due_job_lag_p95_secs: Option<f64>,
    #[arg(long)]
    fault_drain_secs: Option<f64>,
    #[arg(long)]
    idle_rss_mib: Option<f64>,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args, Debug, Clone)]
struct SampleArgs {
    #[arg(long, default_value_t = 5)]
    sample_interval_secs: u64,
    #[arg(long, default_value_t = 12)]
    heartbeat_every_samples: usize,
    #[arg(long)]
    target_pid: Option<u32>,
    #[arg(long)]
    target_process_name: Option<String>,
    #[arg(long)]
    postgres_pid: Option<u32>,
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,
    #[arg(long, env = "CP_BASE_URL")]
    base_url: Option<String>,
    #[arg(long)]
    admin_token: Option<String>,
    #[arg(long)]
    duration_secs: Option<u64>,
}

#[derive(Args, Debug, Clone)]
struct EvaluateArgs {
    /// Path to a PerfMetricsInput JSON file
    #[arg(long)]
    input: Option<PathBuf>,
    /// Or path to workload_report.json (paired with --samples)
    #[arg(long)]
    workload_report: Option<PathBuf>,
    /// Path to samples_5s.jsonl (optional if --input is provided)
    #[arg(long)]
    samples: Option<PathBuf>,
    #[arg(long)]
    target_read_rps: Option<f64>,
    #[arg(long)]
    target_action_rps: Option<f64>,
    #[arg(long)]
    idle_rss_mib: Option<f64>,
    #[arg(long)]
    collection_round_secs: Option<f64>,
    #[arg(long)]
    due_job_lag_p95_secs: Option<f64>,
    #[arg(long)]
    fault_drain_secs: Option<f64>,
    #[arg(long)]
    soak_duration_secs: Option<f64>,
    #[arg(long)]
    output: Option<PathBuf>,
}

fn default_run_id(mode: BenchMode, seed: u64) -> String {
    format!("perf-{}-{}", mode.as_str(), seed)
}

fn resolve_artifacts_dir(explicit: Option<PathBuf>, run_id: &str) -> PathBuf {
    explicit.unwrap_or_else(|| PathBuf::from("artifacts").join("acceptance").join(run_id))
}

#[tokio::main]
async fn main() -> ExitCode {
    match run_cli().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("cp-bench error: {err:#}");
            ExitCode::from(2)
        }
    }
}

async fn run_cli() -> Result<ExitCode> {
    let cli = Cli::parse();
    let mode: BenchMode = cli.mode.into();
    let parsed_clock = parse_and_validate_clock(&cli.clock).map_err(|e| anyhow::anyhow!(e))?;
    let sim_clock = cp_bench::benchmark_sim_clock(parsed_clock);
    let clock = sim_clock.now_utc();
    let _roles = (
        cp_bench::canonical_role_str(cp_core::Role::SuperAdmin),
        cp_bench::canonical_role_str(cp_core::Role::Member),
        cp_bench::canonical_role_str(cp_core::Role::Readonly),
    );
    let run_id = cli.run_id.unwrap_or_else(|| default_run_id(mode, cli.seed));
    let artifacts_dir = resolve_artifacts_dir(cli.artifacts_dir, &run_id);

    match cli.command {
        Some(Commands::Seed(args)) => {
            cmd_seed(mode, cli.seed, clock, &run_id, &artifacts_dir, args).await
        }
        Some(Commands::Run(args)) => {
            cmd_run(mode, cli.seed, clock, &run_id, &artifacts_dir, args).await
        }
        Some(Commands::Sample(args)) => cmd_sample(&run_id, &artifacts_dir, args).await,
        Some(Commands::Evaluate(args)) => cmd_evaluate(mode, &run_id, args),
        None => {
            let plan = SeedPlan::generate(&run_id, mode, cli.seed, clock, None)
                .map_err(|e| anyhow::anyhow!(e))?;
            let summary = serde_json::json!({
                "run_id": run_id,
                "mode": mode,
                "smoke_only": mode == BenchMode::Smoke,
                "seed": cli.seed,
                "fixed_clock_utc": clock,
                "scale": plan.manifest.scale,
                "usage_hint": "Invoke `cp-bench seed`, `cp-bench run`, `cp-bench sample`, or `cp-bench evaluate`"
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn cmd_seed(
    mode: BenchMode,
    seed: u64,
    clock: chrono::DateTime<chrono::Utc>,
    run_id: &str,
    artifacts_dir: &Path,
    args: SeedArgs,
) -> Result<ExitCode> {
    let plan =
        SeedPlan::generate(run_id, mode, seed, clock, None).map_err(|e| anyhow::anyhow!(e))?;
    let manifest_path = args
        .manifest_out
        .unwrap_or_else(|| artifacts_dir.join("manifest.json"));

    if args.dry_run {
        write_manifest_file(&manifest_path, &plan.manifest)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": true,
                "manifest_path": manifest_path,
                "mode": mode,
                "smoke_only": plan.manifest.smoke_only,
                "users": plan.manifest.users.len(),
                "accounts": plan.manifest.accounts.len(),
                "instances": plan.manifest.instances.len(),
                "expected_hourly_rows": plan.manifest.scale.expected_hourly_rows(),
                "expected_300s_buckets": plan.manifest.scale.expected_300s_bucket_rows(),
                "expected_audit_rows": plan.manifest.scale.audit_rows,
            }))?
        );
        return Ok(ExitCode::SUCCESS);
    }

    let db_url = args
        .database_url
        .context("--database-url or DATABASE_URL is required unless --dry-run is set")?;
    let stats = execute_seed(
        &plan,
        &SeedOptions {
            database_url: db_url,
            run_migrations: args.run_migrations,
            clean_existing: args.clean,
            batch_size: args.batch_size,
        },
        Some(&manifest_path),
    )
    .await?;

    println!("{}", serde_json::to_string_pretty(&stats)?);
    Ok(ExitCode::SUCCESS)
}

async fn cmd_run(
    mode: BenchMode,
    seed: u64,
    clock: chrono::DateTime<chrono::Utc>,
    run_id: &str,
    artifacts_dir: &Path,
    args: RunArgs,
) -> Result<ExitCode> {
    let mut scale = ScaleConfig::for_mode(mode);
    if let Some(s) = args.sessions {
        scale.concurrent_sessions = s;
    }
    if let Some(r) = args.read_rps {
        scale.target_read_rps = r;
    }
    if let Some(a) = args.action_rps {
        scale.target_action_rps = a;
    }
    if args.soak_24h {
        scale.warmup_secs = args.warmup_secs.unwrap_or(300);
        scale.steady_secs = args.steady_secs.unwrap_or(86_400);
        scale.rounds = args.rounds.unwrap_or(1);
    } else {
        if let Some(w) = args.warmup_secs {
            scale.warmup_secs = w;
        }
        if let Some(st) = args.steady_secs {
            scale.steady_secs = st;
        }
        if let Some(rn) = args.rounds {
            scale.rounds = rn;
        }
    }
    scale.sample_interval_secs = args.sample_interval_secs.max(1);
    scale.heartbeat_every_samples = args.heartbeat_every_samples.max(1);

    let plan = SeedPlan::generate(run_id, mode, seed, clock, Some(scale.clone()))
        .map_err(|e| anyhow::anyhow!(e))?;
    let manifest_path = artifacts_dir.join("manifest.json");
    let manifest = if let Some(m_path) = &args.manifest {
        read_manifest_file(m_path)?
    } else {
        plan.manifest.clone()
    };

    if args.dry_run {
        write_manifest_file(&manifest_path, &manifest)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": true,
                "run_id": run_id,
                "mode": mode,
                "smoke_only": mode == BenchMode::Smoke,
                "soak_24h": args.soak_24h,
                "scale": scale,
                "manifest_path": manifest_path,
            }))?
        );
        return Ok(ExitCode::SUCCESS);
    }

    let base_url = args
        .base_url
        .clone()
        .context("--base-url or CP_BASE_URL is required unless --dry-run is set")?;

    if args.seed_first {
        let db_url = args
            .database_url
            .clone()
            .context("--database-url is required with --seed-first")?;
        execute_seed(
            &plan,
            &SeedOptions {
                database_url: db_url,
                run_migrations: args.run_migrations,
                clean_existing: args.clean,
                batch_size: 5000,
            },
            Some(&manifest_path),
        )
        .await?;
    } else {
        write_manifest_file(&manifest_path, &manifest)?;
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    let stop_tx_sig = stop_tx.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = stop_tx_sig.send(true);
    });

    let counters = Arc::new(WorkloadLiveCounters::default());
    let admin_token = manifest.users.first().map(|u| u.api_token.clone());

    let sampler_cfg = SamplerConfig {
        run_id: run_id.to_string(),
        artifacts_dir: artifacts_dir.to_path_buf(),
        sample_interval_secs: scale.sample_interval_secs,
        heartbeat_every_samples: scale.heartbeat_every_samples,
        target_pid: args.target_pid,
        target_process_name: args.target_process_name.clone(),
        postgres_pid: args.postgres_pid,
        database_url: args.database_url.clone(),
        base_url: Some(base_url.clone()),
        admin_bearer_token: admin_token,
        duration_secs: None,
    };

    let sampler_handle = tokio::spawn(run_sampler_loop(
        sampler_cfg,
        Arc::clone(&counters),
        stop_rx.clone(),
    ));

    let workload_cfg = WorkloadConfig {
        base_url,
        run_id: run_id.to_string(),
        seed,
        auth_mode: args.auth_mode.into(),
        concurrent_sessions: scale.concurrent_sessions,
        target_read_rps: scale.target_read_rps,
        target_action_rps: scale.target_action_rps,
        warmup_secs: scale.warmup_secs,
        steady_secs: scale.steady_secs,
        rounds: scale.rounds,
        request_timeout_ms: args.request_timeout_ms,
    };

    let workload_res = run_workload(workload_cfg, &manifest, counters, stop_rx).await;
    let _ = stop_tx.send(true);
    let sampler_summary: SamplerSummary =
        sampler_handle.await.context("sampler task join failed")??;
    let workload_report: WorkloadExecutionReport = workload_res?;

    let workload_path = artifacts_dir.join("workload_report.json");
    std::fs::write(
        &workload_path,
        serde_json::to_string_pretty(&workload_report)?,
    )?;

    let eval_input = PerfMetricsInput {
        run_id: run_id.to_string(),
        mode,
        target_read_rps: scale.target_read_rps,
        target_action_rps: scale.target_action_rps,
        worst_round: workload_report.worst_round.clone(),
        idle_rss_mib: args.idle_rss_mib.or(sampler_summary.first_rss_mib),
        peak_rss_mib: sampler_summary.peak_rss_mib,
        avg_host_cpu_pct: sampler_summary.avg_host_cpu_pct,
        collection_round_secs: args.collection_round_secs,
        due_job_enqueue_lag_p95_secs: args.due_job_lag_p95_secs,
        fault_backlog_drain_secs: args.fault_drain_secs,
        rss_growth_24h: sampler_summary.rss_growth_24h.clone(),
    };

    let evaluation = evaluate_perf_01(&eval_input);
    let report_path = artifacts_dir.join("perf_report.json");
    std::fs::write(&report_path, serde_json::to_string_pretty(&evaluation)?)?;

    println!("{}", serde_json::to_string_pretty(&evaluation)?);
    if evaluation.overall_pass {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

async fn cmd_sample(run_id: &str, artifacts_dir: &Path, args: SampleArgs) -> Result<ExitCode> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let stop_tx_sig = stop_tx.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = stop_tx_sig.send(true);
    });

    let cfg = SamplerConfig {
        run_id: run_id.to_string(),
        artifacts_dir: artifacts_dir.to_path_buf(),
        sample_interval_secs: args.sample_interval_secs,
        heartbeat_every_samples: args.heartbeat_every_samples,
        target_pid: args.target_pid,
        target_process_name: args.target_process_name,
        postgres_pid: args.postgres_pid,
        database_url: args.database_url,
        base_url: args.base_url,
        admin_bearer_token: args.admin_token,
        duration_secs: args.duration_secs,
    };
    let counters = Arc::new(WorkloadLiveCounters::default());
    let summary = run_sampler_loop(cfg, counters, stop_rx).await?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_evaluate(mode: BenchMode, run_id: &str, args: EvaluateArgs) -> Result<ExitCode> {
    let input = if let Some(input_path) = args.input {
        let raw = std::fs::read_to_string(&input_path)
            .with_context(|| format!("read evaluate input {}", input_path.display()))?;
        serde_json::from_str::<PerfMetricsInput>(&raw)?
    } else if let Some(wl_path) = args.workload_report {
        let raw = std::fs::read_to_string(&wl_path)
            .with_context(|| format!("read workload report {}", wl_path.display()))?;
        let wl: WorkloadExecutionReport = serde_json::from_str(&raw)?;
        let samples = if let Some(s_path) = &args.samples {
            load_samples_jsonl(s_path)?
        } else {
            Vec::new()
        };
        let peak_rss = samples
            .iter()
            .map(|s| s.app_rss_mib)
            .fold(0.0_f64, f64::max);
        let avg_cpu = if samples.is_empty() {
            0.0
        } else {
            samples.iter().map(|s| s.host_cpu_pct).sum::<f64>() / samples.len() as f64
        };
        let first_rss = samples.first().map(|s| s.app_rss_mib);
        let rss_growth_24h = if !samples.is_empty() {
            compute_rss_growth_24h_vs_2h(&samples, args.soak_duration_secs).ok()
        } else {
            None
        };
        let scale = ScaleConfig::for_mode(mode);
        PerfMetricsInput {
            run_id: run_id.to_string(),
            mode,
            target_read_rps: args.target_read_rps.unwrap_or(scale.target_read_rps),
            target_action_rps: args.target_action_rps.unwrap_or(scale.target_action_rps),
            worst_round: wl.worst_round,
            idle_rss_mib: args.idle_rss_mib.or(first_rss),
            peak_rss_mib: peak_rss,
            avg_host_cpu_pct: avg_cpu,
            collection_round_secs: args.collection_round_secs,
            due_job_enqueue_lag_p95_secs: args.due_job_lag_p95_secs,
            fault_backlog_drain_secs: args.fault_drain_secs,
            rss_growth_24h,
        }
    } else {
        anyhow::bail!("evaluate requires either --input <PerfMetricsInput.json> or --workload-report <workload_report.json>");
    };

    let report = evaluate_perf_01(&input);
    let json = serde_json::to_string_pretty(&report)?;
    if let Some(out_path) = args.output {
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, &json)?;
    }
    println!("{json}");
    if report.overall_pass {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}
