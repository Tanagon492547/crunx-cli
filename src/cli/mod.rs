pub mod auth;
pub mod batch;
pub mod doctor;
pub mod feedback;
pub mod feedback_export;
pub mod feedback_merge;
pub mod hints;
pub mod hook;
pub mod init;
pub mod model;
pub mod model_connect;
pub mod queue;
pub mod remote;
pub mod report;
pub mod scan;
pub mod stats;
pub mod ui;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use crate::providers::routing::RoutingRole;

const QUICK_START_HELP: &str = "\
Quick Start:
  Standalone (1 PC) : crux init  ->  crux scan --diff
  Host Server       : crux init  ->  crux serve --host 0.0.0.0 --ephemeral
  Client PC         : crux login http://<HOST_IP>:4815  ->  crux scan --diff
  Background Scan   : crux scan --diff -d  ->  crux ps -a  |  crux logs -f  |  crux stop <ID>
  Fast 0-Token Scan : crux scan --static-only  |  crux scan --diff --spec docs/plan.md
  Models & Cloud    : crux model list  |  crux model set <MODEL>  |  crux model connect <PRESET>
  Upgraded GPU/RAM? : crux init --rescan-hardware

Need help? Run `crux doctor` to check your setup, or `crux help <command>` for details.";

#[derive(Debug, Parser)]
#[command(
    name = "crux",
    version,
    about = "CRUX — Self-Hosted Local AI Gateway & State-Driven DevSecOps Orchestrator",
    after_help = QUICK_START_HELP,
    propagate_version = true
)]
pub struct Cli {
    /// Suppress decorative UI and mascot output
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Override 0-token actor/lane identity
    #[arg(long, global = true, value_name = "NAME")]
    pub actor: Option<String>,

    /// Override project root directory boundary
    #[arg(long, global = true, value_name = "PATH")]
    pub root: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanFocus {
    All,
    Security,
    Test,
    Perf,
}

impl ScanFocus {
    pub fn parse_lenient(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("security") => Self::Security,
            Some("test") => Self::Test,
            Some("perf") => Self::Perf,
            _ => Self::All,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Security => "security",
            Self::Test => "test",
            Self::Perf => "perf",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    Md,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOnSeverity {
    P0,
    P1,
    P2,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan local hardware (RAM/VRAM), initialize config & auto-generate Host passphrase
    Init {
        /// Overwrite existing machine config if present
        #[arg(long)]
        force: bool,

        /// Regenerate ~/.crux/server.token (invalidates old Host passphrase)
        #[arg(long)]
        rotate_token: bool,

        /// Rescan CPU/RAM/GPU and update only hardware-tuned defaults (keeps models, routing & Host key)
        #[arg(long)]
        rescan_hardware: bool,
    },

    /// Log in to a remote CRUX Host server and save a session token automatically
    Login {
        /// Remote Host URL (e.g. http://192.168.1.10:4815)
        server_url: String,

        /// Host passphrase (optional; prompts interactively when omitted)
        #[arg(long)]
        passphrase: Option<String>,
    },

    /// Revoke the active remote session and reset server_url
    Logout,

    /// Verify hardware, budget, providers, static scanners, permissions, and repo safety (UE-06)
    Doctor,

    /// Run a hybrid 0-token + AI security/test scan
    Scan {
        /// Target file or directory (defaults to project root or --diff scope)
        target: Option<PathBuf>,

        /// Scan only files modified in git diff
        #[arg(long)]
        diff: bool,

        /// Base git ref for `--diff` (defaults to auto-detecting main/master/develop)
        #[arg(long, value_name = "REF")]
        base: Option<String>,

        /// Estimate files, dependency hops, and token budget without calling an LLM (0 Token)
        #[arg(long)]
        dry_run: bool,

        /// Focus micro-tasking prompts on a specific area
        #[arg(long, value_enum, default_value_t = ScanFocus::All)]
        focus: ScanFocus,

        /// Model routing role from [routing]
        #[arg(long, value_enum, default_value_t = RoutingRole::Scan)]
        route: RoutingRole,

        /// Shorthand for --route deep-audit
        #[arg(long)]
        deep: bool,

        /// Report output format
        #[arg(long, value_enum, default_value_t = ReportFormat::Md)]
        format: ReportFormat,

        /// Do not persist scan reports on disk after returning output
        #[arg(long)]
        ephemeral: bool,

        /// Exit non-zero if any finding is at or above this severity (for CI / git hooks)
        #[arg(long, value_enum)]
        fail_on: Option<FailOnSeverity>,

        /// Submit scan in background and return immediately (Docker-style `-d`)
        #[arg(short = 'd', long)]
        detach: bool,

        /// Run 0-token static & CVE scanners only (fast sweep, no LLM / Ollama needed)
        #[arg(long)]
        static_only: bool,

        /// Extra spec/plan/flow markdown file(s) to include in context (repeatable, UE-02 bounded)
        #[arg(long = "spec", value_name = "PATH")]
        spec: Vec<PathBuf>,
    },

    /// Check progress of a specific job or the current project's latest job (alias: `logs`)
    #[command(visible_alias = "logs")]
    Status {
        /// Specific job ID to inspect (defaults to project's latest job)
        job_id: Option<String>,

        /// Stream live status updates until finished (Ctrl+C detaches without cancelling)
        #[arg(short = 'f', long)]
        follow: bool,
    },

    /// Display strict FIFO queue (scoped to current project by default; alias: `ps`)
    #[command(visible_alias = "ps")]
    Queue {
        /// Show queued jobs across all projects
        #[arg(short = 'a', long)]
        all: bool,
    },

    /// Cancel a queued or running job immediately (alias: `stop`)
    #[command(visible_alias = "stop")]
    Cancel {
        /// Job ID to cancel
        job_id: String,

        /// Host Admin override: cancel any job across all projects (local Host only)
        #[arg(long)]
        all: bool,
    },

    /// Inspect, switch, or securely connect/disconnect Local & Cloud AI models
    Model {
        #[command(subcommand)]
        action: Option<model::ModelAction>,
    },

    /// Record, list, delete, or export (--export) feedback on findings (teaches CRUX to avoid repeated false positives)
    Feedback {
        /// Finding ID (e.g. SEC-001) — required when recording feedback
        finding_id: Option<String>,

        /// Verdict: fp (false positive), valid, or wontfix
        #[arg(long)]
        verdict: Option<String>,

        /// Concise explanation of why the finding is FP / valid / wontfix
        #[arg(long)]
        reason: Option<String>,

        /// Memory scope: project (default) or global
        #[arg(long, default_value = "project")]
        scope: String,

        /// Optional job ID associated with the finding
        #[arg(long)]
        job: Option<String>,

        /// Optional short pattern key for deduplication (e.g. prisma-sqli)
        #[arg(long)]
        pattern: Option<String>,

        /// Optional model name for precision tracking (auto-fills active model if omitted)
        #[arg(long)]
        model: Option<String>,

        /// List saved feedback entries
        #[arg(long)]
        list: bool,

        /// Delete a feedback entry by numeric ID
        #[arg(long, value_name = "ID")]
        delete: Option<i64>,

        /// Export Zero-Leak diagnostic feedback & telemetry bundle as JSON
        #[arg(long)]
        export: bool,

        /// Merge and triage multiple exported `crux-feedback-*.json` bundles from a directory
        #[arg(long, value_name = "DIR")]
        merge: Option<PathBuf>,

        /// Optional output path for --export or --merge (defaults to ~/.crux/exports/crux-feedback-YYYYMMDD-HHMMSS.json)
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,

        /// Keep real actor/project names in --export (default anonymizes as dev-01/proj-01)
        #[arg(long)]
        include_names: bool,

        /// Include/administer entries across all projects (local Host Admin override for --delete)
        #[arg(long)]
        all: bool,
    },

    /// Read the latest or a specific isolated scan report
    Report {
        /// Report target ('latest' or job ID)
        #[arg(default_value = "latest")]
        target: String,

        /// Include reports across all projects
        #[arg(long)]
        all: bool,

        /// Output format override
        #[arg(long, value_enum)]
        format: Option<ReportFormat>,
    },

    /// Display Token Ledger savings and project leaderboard
    Stats {
        /// Show token savings for the current actor (default)
        #[arg(long)]
        me: bool,

        /// Show token savings leaderboard for the current project
        #[arg(long)]
        leaderboard: bool,

        /// Show Local vs Cloud model benchmark table (runs, latency, tokens, precision)
        #[arg(long)]
        models: bool,

        /// Time window: 7, 30, positive integer days, or 'all'
        #[arg(long, default_value = "30")]
        days: String,

        /// Aggregate stats across all projects
        #[arg(long)]
        all: bool,
    },

    /// Manage the non-destructive Git pre-push hook (`crux hook install|uninstall|status`)
    Hook {
        #[command(subcommand)]
        action: hook::HookAction,
    },

    /// Start the self-hosted Team HTTP daemon
    Serve {
        /// Bind host address
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Bind TCP port
        #[arg(long, default_value_t = 4815)]
        port: u16,

        /// Keep reports ephemeral in server mode
        #[arg(long)]
        ephemeral: bool,
    },

    /// Start the Async MCP Server over stdio (strictly silent stdout for non-JSON-RPC)
    Mcp,
}

pub async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Init {
            force,
            rotate_token,
            rescan_hardware,
        } => init::execute(force, rotate_token, rescan_hardware, cli.quiet).await?,
        Commands::Login {
            server_url,
            passphrase,
        } => {
            auth::execute_login(server_url, passphrase, cli.quiet, cli.actor, cli.root).await?;
        }
        Commands::Logout => {
            auth::execute_logout(cli.quiet).await?;
        }
        Commands::Doctor => doctor::execute(cli.quiet, cli.root).await?,
        Commands::Scan {
            target,
            diff,
            base,
            dry_run,
            focus,
            route,
            deep,
            format,
            ephemeral,
            fail_on,
            detach,
            static_only,
            spec,
        } => {
            let resolved_route = if deep { RoutingRole::DeepAudit } else { route };
            scan::execute(scan::ScanOptions {
                target,
                diff,
                diff_base: base,
                dry_run,
                focus,
                route: resolved_route,
                format,
                ephemeral,
                fail_on,
                detach,
                static_only,
                spec_files: spec,
                quiet: cli.quiet,
                actor: cli.actor,
                root: cli.root,
            })
            .await?;
        }
        Commands::Status { job_id, follow } => {
            queue::execute_status(job_id, follow, cli.actor, cli.root).await?;
        }
        Commands::Queue { all } => {
            queue::execute_queue(all, cli.quiet, cli.actor, cli.root).await?;
        }
        Commands::Cancel { job_id, all } => {
            queue::execute_cancel(job_id, all, cli.actor, cli.root).await?;
        }
        Commands::Model { action } => model::execute(action, cli.quiet, cli.root).await?,
        Commands::Feedback {
            finding_id,
            verdict,
            reason,
            scope,
            job,
            pattern,
            model,
            list,
            delete,
            export,
            merge,
            out,
            include_names,
            all,
        } => {
            feedback::execute(feedback::FeedbackOptions {
                finding_id,
                verdict,
                reason,
                scope,
                job_id: job,
                pattern_key: pattern,
                model,
                list,
                delete_id: delete,
                export,
                merge_dir: merge,
                out,
                include_names,
                all,
                quiet: cli.quiet,
                actor: cli.actor,
                root: cli.root,
            })
            .await?;
        }
        Commands::Report {
            target,
            all,
            format,
        } => report::execute(report::ReportOptions {
            target,
            all,
            format,
            actor: cli.actor,
            root: cli.root,
        })
        .await?,
        Commands::Stats {
            me,
            leaderboard,
            models,
            days,
            all,
        } => {
            stats::execute(stats::StatsOptions {
                me,
                leaderboard,
                models,
                days,
                all,
                quiet: cli.quiet,
                actor: cli.actor,
                root: cli.root,
            })
            .await?;
        }
        Commands::Hook { action } => {
            hook::execute(action, cli.quiet, cli.root).await?;
        }
        Commands::Serve {
            host,
            port,
            ephemeral,
        } => {
            crate::server::serve(host, port, ephemeral, cli.quiet).await?;
        }
        Commands::Mcp => {
            // Non-Negotiable Rule #4: Never print banners, mascots, or logs to stdout.
            crate::mcp::serve_stdio(cli.root, cli.actor).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_twelve_subcommands_and_help_cheat_sheet() {
        let cases: &[&[&str]] = &[
            &["crux", "init", "--force", "--rotate-token", "--rescan-hardware"],
            &["crux", "login", "http://127.0.0.1:4815"],
            &["crux", "logout"],
            &["crux", "doctor"],
            &["crux", "scan", "src", "--diff", "--dry-run", "--focus", "security", "--ephemeral"],
            &["crux", "scan", "--diff", "-d"],
            &["crux", "scan", "--diff", "--detach"],
            &["crux", "scan", "--static-only"],
            &["crux", "scan", "--diff", "--focus", "test", "--spec", "docs/plan.md", "--spec", "docs/flow.md"],
            &["crux", "status", "job-123"],
            &["crux", "status", "-f", "job-123"],
            &["crux", "logs", "-f"],
            &["crux", "queue", "--all"],
            &["crux", "ps"],
            &["crux", "ps", "-a"],
            &["crux", "cancel", "job-123"],
            &["crux", "stop", "job-123"],
            &["crux", "model"],
            &["crux", "model", "list"],
            &["crux", "model", "set", "qwen3:4b", "--provider", "local_main", "--role", "scan"],
            &["crux", "model", "connect", "gemini", "--api-key-stdin"],
            &["crux", "model", "connect", "custom", "--name", "ai.psu.blue", "--base-url", "https://ai.psu.blue/v1", "--model", "qwen/qwen4-35b-a3b", "--env-var", "PSU_API_KEY", "--role", "all"],
            &["crux", "model", "disconnect", "psu_ai"],
            &["crux", "feedback", "--list"],
            &["crux", "feedback", "--delete", "1"],
            &["crux", "feedback", "--export"],
            &["crux", "feedback", "--export", "--all", "--out", "C:/tmp/diag.json", "--include-names"],
            &["crux", "feedback", "--merge", "C:/tmp/exports"],
            &["crux", "feedback", "SEC-001", "--verdict", "fp", "--reason", "Parameterized"],
            &["crux", "report", "latest", "--format", "json"],
            &["crux", "stats", "--leaderboard", "--days", "7", "--all"],
            &["crux", "stats", "--models", "--all"],
            &["crux", "hook", "install"],
            &["crux", "hook", "uninstall"],
            &["crux", "hook", "status"],
            &["crux", "serve", "--host", "127.0.0.1", "--port", "9000", "--ephemeral"],
            &["crux", "--quiet", "--actor", "athen", "mcp"],
        ];

        for args in cases {
            let parsed = Cli::try_parse_from(*args);
            assert!(parsed.is_ok(), "failed to parse {:?}: {:?}", args, parsed.err());
        }

        use clap::CommandFactory;
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("Quick Start"));
        assert!(help.contains("crux login"));
        assert!(help.contains("crux model connect"));
        assert!(help.contains("--static-only"));
        assert!(help.contains("--rescan-hardware"));
    }

    #[test]
    fn parses_global_flags_in_any_position() {
        let cli = Cli::try_parse_from([
            "crux",
            "scan",
            "--dry-run",
            "--quiet",
            "--actor",
            "athen",
            "--root",
            ".",
        ])
        .expect("should parse global flags after subcommand");

        assert!(cli.quiet);
        assert_eq!(cli.actor.as_deref(), Some("athen"));
        assert_eq!(cli.root, Some(PathBuf::from(".")));
            match cli.command {
                Commands::Scan { dry_run, focus, route, deep, format, .. } => {
                    assert!(dry_run);
                    assert_eq!(focus, ScanFocus::All);
                    assert_eq!(route, RoutingRole::Scan);
                    assert!(!deep);
                    assert_eq!(format, ReportFormat::Md);
                }
                other => panic!("expected Scan command, got {:?}", other),
            }
        }

    #[test]
    fn parses_route_and_deep_flags() {
        let cli_route = Cli::try_parse_from(["crux", "scan", "--route", "deep-audit"]).unwrap();
        match cli_route.command {
            Commands::Scan { route, deep, .. } => {
                assert_eq!(route, RoutingRole::DeepAudit);
                assert!(!deep);
            }
            other => panic!("expected Scan command, got {:?}", other),
        }

        let cli_deep = Cli::try_parse_from(["crux", "scan", "--deep"]).unwrap();
        match cli_deep.command {
            Commands::Scan { deep, .. } => assert!(deep),
            other => panic!("expected Scan command, got {:?}", other),
        }
    }
}
