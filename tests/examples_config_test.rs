use std::fs;
use std::path::Path;

use crux::config::load_machine_config;
use crux::config::project::ProjectConfig;
use crux::providers::routing::{resolve_route, RoutingRole};

#[test]
fn example_machine_config_parses_and_validates() {
    let cfg = load_machine_config(Path::new("examples/config.example.toml"))
        .expect("examples/config.example.toml must parse and pass MachineConfig::validate()");

    assert!(cfg.providers.contains_key("local_main"));
    assert!(cfg.providers.contains_key("claude_deep"));
    assert!(cfg.providers.contains_key("gemini_fast"));

    assert_eq!(
        resolve_route(&cfg, RoutingRole::Summarize).unwrap().provider_name,
        "local_main"
    );
    assert_eq!(
        resolve_route(&cfg, RoutingRole::Scan).unwrap().provider_name,
        "local_main"
    );
    assert_eq!(
        resolve_route(&cfg, RoutingRole::DeepAudit).unwrap().provider_name,
        "claude_deep"
    );
}

#[test]
fn example_project_config_and_mcp_json_parse_cleanly() {
    let proj_raw = fs::read_to_string("examples/.crux.example.toml").unwrap();
    let proj: ProjectConfig =
        toml::from_str(&proj_raw).expect("examples/.crux.example.toml must parse");
    assert_eq!(proj.project.name.as_deref(), Some("my-service"));
    assert!(proj.scanners.enabled.iter().any(|s| s == "osv"));

    let mcp_raw = fs::read_to_string("examples/mcp.example.json").unwrap();
    let mcp: serde_json::Value =
        serde_json::from_str(&mcp_raw).expect("examples/mcp.example.json must be valid JSON");
    assert_eq!(mcp["mcpServers"]["crux"]["command"], "crux");
    assert_eq!(mcp["mcpServers"]["crux"]["args"][0], "mcp");
}
