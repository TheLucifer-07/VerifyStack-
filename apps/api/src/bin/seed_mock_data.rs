//! CLI utility for reproducible synthetic database seeding, validation, and safe cleanup (`W05.EXT`).
//! Refuses production/hosted environments and requires explicit synthetic confirmation flags.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use vs_api::synthetic::{
    cleanup_synthetic_data, ensure_synthetic_env_safe, generate_and_seed_synthetic_dataset,
    load_dataset_config_toml, validate_synthetic_integrity, DatasetSize, GeneratorConfig,
    OutcomeMix,
};
use vs_api::{run_embedded_migrations, ApiAppEnv, DbConfig};

#[derive(Debug, Parser)]
#[command(
    name = "seed_mock_data",
    about = "Seed, validate, or safely clean synthetic W05.EXT datasets in PostgreSQL"
)]
struct Args {
    /// Dataset scale preset: small (1k), dev (10k), integration (100k), scale (1M), stress (5M)
    #[arg(long, default_value = "dev")]
    size: String,

    /// Optional TOML config file (e.g. fixtures/synthetic/dataset_config.toml)
    #[arg(long)]
    config: Option<PathBuf>,

    /// Deterministic PRNG seed
    #[arg(long)]
    seed: Option<u64>,

    /// PASS/FAIL/INCONCLUSIVE/ERROR percentage mix, e.g. 70,15,10,5
    #[arg(long)]
    mix: Option<String>,

    /// Validate distribution and safety checks without touching the database
    #[arg(long)]
    dry_run: bool,

    /// Validate an already-seeded synthetic database
    #[arg(long)]
    validate_only: bool,

    /// Remove ONLY synthetic records (`is_synthetic = true`) from the target DB
    #[arg(long)]
    cleanup: bool,

    /// Required confirmation flag for `--cleanup`
    #[arg(long)]
    confirm_cleanup: bool,

    /// Explicitly affirm target DB is a synthetic-data test environment (or set VERIFYSTACK_SYNTHETIC_ENV=1)
    #[arg(long)]
    allow_synthetic: bool,

    /// Explicitly permit non-loopback non-production development host (e.g. isolated dev DB)
    #[arg(long)]
    allow_remote_dev: bool,

    /// Apply embedded SQL migrations (`0001`..`0011`) before seeding
    #[arg(long)]
    migrate: bool,

    /// Skip ANALYZE after ingestion
    #[arg(long)]
    skip_analyze: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("seed_mock_data error: {err}");
            ExitCode::from(1)
        }
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse();

    let mut cfg = if let Some(ref p) = args.config {
        load_dataset_config_toml(p)?
    } else {
        GeneratorConfig::default()
    };

    cfg.size = DatasetSize::parse(&args.size)?;
    if let Some(s) = args.seed {
        cfg.seed = s;
    }
    if let Some(ref mix_str) = args.mix {
        let parts: Vec<u32> = mix_str
            .split(',')
            .map(|p| p.trim().parse::<u32>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid --mix format: {e}"))?;
        if parts.len() != 4 {
            return Err(
                "--mix expects 4 comma-separated integers: pass,fail,inconclusive,error".to_owned(),
            );
        }
        cfg.outcome_mix = OutcomeMix {
            pass_pct: parts[0],
            fail_pct: parts[1],
            inconclusive_pct: parts[2],
            error_pct: parts[3],
        };
        cfg.outcome_mix.validate()?;
    }

    let env_synthetic = std::env::var("VERIFYSTACK_SYNTHETIC_ENV")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    cfg.explicit_synthetic_env = args.allow_synthetic || env_synthetic;
    cfg.allow_remote_dev = args.allow_remote_dev;
    cfg.dry_run = args.dry_run;
    cfg.run_analyze = !args.skip_analyze;

    if cfg.dry_run {
        let dummy = cfg.clone();
        let counts = dummy.size.counts();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": true,
                "size": dummy.size.as_str(),
                "seed": dummy.seed,
                "outcome_mix": dummy.outcome_mix,
                "primary_total": counts.total_primary(),
                "counts": counts
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let raw_app_env = std::env::var("APP_ENV").unwrap_or_else(|_| "local".to_owned());
    let app_env = ApiAppEnv::parse(&raw_app_env).map_err(|e| e.to_string())?;
    let db_cfg = DbConfig::from_lookup(app_env, |k| {
        if k == "DATABASE_URL" || k == "MIGRATION_DATABASE_URL" {
            if let Ok(seed_url) = std::env::var("SEED_DATABASE_URL") {
                if !seed_url.trim().is_empty() {
                    return Ok(seed_url);
                }
            }
            if k == "DATABASE_URL" {
                if let Ok(mig_url) = std::env::var("MIGRATION_DATABASE_URL") {
                    if !mig_url.trim().is_empty() {
                        return Ok(mig_url);
                    }
                }
            }
        }
        std::env::var(k)
    })
    .map_err(|e| e.to_string())?;

    ensure_synthetic_env_safe(&db_cfg, cfg.explicit_synthetic_env, cfg.allow_remote_dev)?;

    let pool = db_cfg
        .connect_migration_pool()
        .await
        .map_err(|e| format!("DB connect failed: {e}"))?;

    if args.migrate {
        eprintln!("Applying embedded migrations (0001..0011)...");
        run_embedded_migrations(&pool)
            .await
            .map_err(|e| format!("migration failed: {e}"))?;
    }

    if args.cleanup {
        let confirm_env = std::env::var("VERIFYSTACK_CONFIRM_CLEANUP")
            .ok()
            .is_some_and(|v| v == "YES");
        let report = cleanup_synthetic_data(
            &pool,
            &db_cfg,
            cfg.explicit_synthetic_env,
            cfg.allow_remote_dev,
            args.confirm_cleanup || confirm_env,
        )
        .await?;
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    if args.validate_only {
        let val = validate_synthetic_integrity(&pool).await?;
        println!(
            "{}",
            serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let report = generate_and_seed_synthetic_dataset(&pool, &db_cfg, &cfg, |msg| {
        eprintln!("[seed_mock_data] {msg}");
    })
    .await?;

    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}
