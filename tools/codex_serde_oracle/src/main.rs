// Codex CLI's hooks.json reader, for recording what it loads.
//
// The types below are copied from openai/codex at tag rust-v0.174.0, licensed under the
// Apache License 2.0: HooksFile from codex-rs/config/src/hook_config.rs, and HookEventsToml,
// MatcherGroup, HookHandlerConfig, HookFailurePolicy and deserialize_mcp_tool_input from
// codex-rs/protocol/src/hooks.rs, with Serialize, JsonSchema and doc comments left out.
// Cargo.toml pins serde and serde_json to the versions in that tag's Cargo.lock, with the
// serde_json features the codex CLI's dependency graph turns on.
use serde::Deserialize;
use std::io::Read;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct HooksFile {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    hooks: HookEventsToml,
}

#[derive(Debug, Default, Deserialize)]
#[allow(dead_code)]
struct HookEventsToml {
    #[serde(rename = "PreModelRequest", default)] a: Vec<MatcherGroup>,
    #[serde(rename = "PostModelRequest", default)] b: Vec<MatcherGroup>,
    #[serde(rename = "PreToolUse", default)] c: Vec<MatcherGroup>,
    #[serde(rename = "PermissionRequest", default)] d: Vec<MatcherGroup>,
    #[serde(rename = "PostToolUse", default)] e: Vec<MatcherGroup>,
    #[serde(rename = "PreCompact", default)] f: Vec<MatcherGroup>,
    #[serde(rename = "PostCompact", default)] g: Vec<MatcherGroup>,
    #[serde(rename = "SessionStart", default)] h: Vec<MatcherGroup>,
    #[serde(rename = "SessionEnd", default)] i: Vec<MatcherGroup>,
    #[serde(rename = "UserPromptSubmit", default)] j: Vec<MatcherGroup>,
    #[serde(rename = "SubagentStart", default)] k: Vec<MatcherGroup>,
    #[serde(rename = "SubagentStop", default)] l: Vec<MatcherGroup>,
    #[serde(rename = "Stop", default)] m: Vec<MatcherGroup>,
    #[serde(rename = "Interrupt", default)] n: Vec<MatcherGroup>,
}

#[derive(Debug, Default, Deserialize)]
#[allow(dead_code)]
struct MatcherGroup {
    #[serde(default)]
    matcher: Option<String>,
    #[serde(default)]
    hooks: Vec<HookHandlerConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
#[allow(dead_code)]
enum HookHandlerConfig {
    #[serde(rename = "command")]
    Command {
        command: String,
        #[serde(default, rename = "commandWindows", alias = "command_windows")]
        command_windows: Option<String>,
        #[serde(default, rename = "timeout")]
        timeout_sec: Option<u64>,
        #[serde(default)]
        r#async: bool,
        #[serde(default, rename = "statusMessage")]
        status_message: Option<String>,
        #[serde(default, rename = "onFailure")]
        on_failure: Option<HookFailurePolicy>,
        #[serde(default, rename = "additionalContextLimit")]
        additional_context_limit: Option<usize>,
    },
    #[serde(rename = "mcp_tool")]
    McpTool {
        server: String,
        tool: String,
        #[serde(default, deserialize_with = "deserialize_mcp_tool_input")]
        input: serde_json::Map<String, serde_json::Value>,
        #[serde(default, rename = "timeout")]
        timeout_sec: Option<u64>,
        #[serde(default, rename = "statusMessage")]
        status_message: Option<String>,
        #[serde(default, rename = "onFailure")]
        on_failure: Option<HookFailurePolicy>,
        #[serde(default, rename = "additionalContextLimit")]
        additional_context_limit: Option<usize>,
    },
    #[serde(rename = "prompt")]
    Prompt {},
    #[serde(rename = "agent")]
    Agent {},
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
enum HookFailurePolicy { Continue, Block }

fn deserialize_mcp_tool_input<'de, D>(d: D) -> Result<serde_json::Map<String, serde_json::Value>, D::Error>
where D: serde::Deserializer<'de> {
    let input = serde_json::Map::deserialize(d)?;
    fn representable(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Null => false,
            serde_json::Value::Number(n) => !n.is_u64() || n.as_i64().is_some(),
            serde_json::Value::Array(items) => items.iter().all(representable),
            serde_json::Value::Object(items) => items.values().all(representable),
            serde_json::Value::Bool(_) | serde_json::Value::String(_) => true,
        }
    }
    if !input.values().all(representable) {
        return Err(serde::de::Error::custom("MCP hook input must be representable as TOML"));
    }
    Ok(input)
}

fn main() {
    // stdin: JSON array of strings, each a hooks.json text; prints OK or ERR per item
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s).unwrap();
    let docs: Vec<String> = serde_json::from_str(&s).unwrap();
    for d in docs {
        match serde_json::from_str::<HooksFile>(&d) {
            Ok(_) => println!("OK"),
            Err(e) => println!("ERR {e}"),
        }
    }
}
