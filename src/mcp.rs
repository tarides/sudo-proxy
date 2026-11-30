use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    AnnotateAble, CallToolResult, Content, Implementation, ListResourcesResult,
    PaginatedRequestParams, RawResource, ReadResourceRequestParams, ReadResourceResult,
    ResourceContents, ServerCapabilities, ServerInfo,
};
use rmcp::service::RequestContext;
use rmcp::{
    schemars, tool, tool_handler, tool_router, ErrorData as McpError, RoleServer, ServerHandler,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::hosts::HostsConfig;
use crate::protocol::{self, Action, Request, Response, Status};
use crate::server::default_socket_path;

const DEFAULT_TIMEOUT_MS: u64 = 120_000;
const MAX_TIMEOUT_MS: u64 = 600_000;

/// Choose the client-side read deadline for an `execute` request (issue #54).
///
/// An unprivileged command runs as the invoking user with no escalation, so the
/// wall-clock `timeout` adds little safety but can falsely fail a command that
/// was approved and ran — the deadline also counts human-approval latency, and a
/// caller that retries a "timed-out" side-effecting command then double-executes.
/// So the timeout is **opt-in** for unprivileged requests: honored when the
/// caller sets it, otherwise `None` (the read waits as long as the daemon needs).
/// The daemon still bounds the command — the approval prompt is 60 s
/// default-deny and the executor has its own exec timeout — and a dead tunnel is
/// still caught by the connect/write phases and by EOF, so an unbounded read
/// cannot hang on a daemon that has died. Privileged requests keep the default
/// bound. An explicit `timeout` is always honored (and clamped to the max).
fn read_timeout_for(privileged: bool, timeout_ms: Option<u64>) -> Option<Duration> {
    match timeout_ms {
        Some(ms) => Some(Duration::from_millis(ms.min(MAX_TIMEOUT_MS))),
        None if privileged => Some(Duration::from_millis(DEFAULT_TIMEOUT_MS)),
        None => None,
    }
}

/// Strip every forbidden prompt character (`protocol::is_dangerous_char`:
/// controls, format, separators, default-ignorables such as emoji variation
/// selectors) from the MCP `description` before it becomes `reason`. The daemon
/// rejects any request whose `reason` holds one, so without this an agent's
/// `"Restart nginx ⚠️"` (U+FE0F) would fail validation. The daemon gate itself
/// stays strict; this only keeps the common MCP path working.
fn sanitize_description(desc: &str) -> String {
    desc.chars()
        .filter(|c| !protocol::is_dangerous_char(*c))
        .collect()
}

/// Build the outgoing `Request` from the tool parameters. Exactly one command
/// form is accepted: a structured `plan`, or the legacy `pipeline` / `argv`.
/// The daemon re-validates; this is only the client-side assembly.
fn build_request(params: &ExecuteParams, host: String) -> Result<Request, String> {
    let has_plan = params.plan.is_some();
    let has_pipeline = params.pipeline.as_ref().is_some_and(|p| !p.is_empty());
    let has_argv = params.argv.as_ref().is_some_and(|a| !a.is_empty());
    if has_plan && (has_pipeline || has_argv) {
        return Err("Provide either `plan` or `argv`/`pipeline`, not both.".to_string());
    }

    let session = "sudo-proxy-mcp".to_string();
    let env = params.env.clone().unwrap_or_default();
    let reason = sanitize_description(params.description.as_deref().unwrap_or_default());

    let mut req = if let Some(plan_json) = &params.plan {
        let plan: protocol::Plan =
            serde_json::from_value(plan_json.clone()).map_err(|e| format!("invalid plan: {e}"))?;
        Request::new_plan(
            host,
            session,
            plan,
            env,
            reason,
            params.privileged,
            params.forward_agent,
        )
    } else {
        let pipeline = match (&params.pipeline, &params.argv) {
            (Some(p), _) if !p.is_empty() => p.clone(),
            (_, Some(argv)) if !argv.is_empty() => vec![argv.clone()],
            _ => return Err("Either `argv`, `pipeline`, or `plan` must be provided.".to_string()),
        };
        Request::new(
            host,
            session,
            pipeline,
            env,
            reason,
            params.privileged,
            params.forward_agent,
        )
    };
    req.requester = mcp_requester(params.requester.as_deref());
    Ok(req)
}

/// The `requester` value this server puts on the wire (issue #25). Everything
/// arriving through MCP is AI-originated, so the value is forced into the `ai`
/// namespace: absent/blank -> `"ai"`, an already-prefixed value is kept, and
/// anything else becomes `"ai:<value>"` — a client cannot declare itself
/// `"human"` to suppress the approver's AI banner. Still client-side only: the
/// daemon treats the field as untrusted display metadata.
fn mcp_requester(declared: Option<&str>) -> String {
    let v = declared.map(str::trim).unwrap_or("");
    if v.is_empty() || v == "ai" || v == "ai:" {
        "ai".to_string()
    } else if v.starts_with("ai:") {
        v.to_string()
    } else {
        format!("ai:{v}")
    }
}
/// Total timeout for control requests (stop/ping). They never wait on a
/// human, so anything beyond connect + one round-trip means trouble.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether SUDO_PROXY_MCP_VERBOSE is set. MCP stdio is JSON-RPC over
/// stdout, so the only safe trace sink is stderr. Cached once at first
/// use; an unset value disables tracing with no per-call cost.
fn mcp_verbose() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| {
        std::env::var("SUDO_PROXY_MCP_VERBOSE")
            .map(|v| !v.is_empty() && v != "0")
            .unwrap_or(false)
    })
}

/// stderr-only trace, gated on `SUDO_PROXY_MCP_VERBOSE`. Prefix all
/// messages with `[mcp]` so they're greppable in the user's terminal.
macro_rules! mcp_trace {
    ($($arg:tt)*) => {
        if $crate::mcp::mcp_verbose() {
            eprintln!("[mcp] {}", format!($($arg)*));
        }
    };
}

// ---------------------------------------------------------------------------
// Tool parameter schemas
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ExecuteParams {
    /// Command as argument array
    pub argv: Option<Vec<String>>,

    /// Pipeline of commands, each as an argument array. Use this for piped commands like [["ls", "/tmp"], ["wc", "-l"]].
    #[serde(default)]
    pub pipeline: Option<Vec<Vec<String>>>,

    /// Structured execution plan (advanced; mutually exclusive with `argv`/`pipeline`).
    /// A JSON object the daemon executes *directly* — it builds no shell command
    /// line, and a shell runs only where the plan names one — and renders stage by stage at the approval prompt, so every real
    /// binary and per-stage privilege is visible. Prefer this over wrapping
    /// commands in `bash -lc`. Nodes are `op`-tagged, e.g.
    /// {"op":"exec","argv":["sysctl","-w","vm.mmap_rnd_bits=28"]} (one command);
    /// {"op":"pipe","stages":[{"op":"exec",...},{"op":"exec",...}]} (= `|`);
    /// {"op":"run","steps":[...]} (≈ `&&`: run in order, stop on first failure);
    /// {"op":"seq","steps":[...]} (≈ `;`: run every step regardless of exit);
    /// {"op":"alt","steps":[...]} (≈ `||`: run until one succeeds);
    /// {"op":"run-as","as":"root","do":{...}} or {"op":"run-as","as":"user","name":"alice","do":{...}};
    /// {"op":"redirect","stream":"stdout","target":{"to":"file","path":"/tmp/o","mode":"truncate"},"do":{...}};
    /// {"op":"setenv","key":"LANG","value":"C","do":{...}}; {"op":"chdir","dir":"/srv","do":{...}};
    /// {"op":"shell","shell":"bash","script":"..."} (explicit opaque escape hatch;
    /// an exec whose program is a shell, e.g. ["sh","-c",...], also behind a
    /// wrapper such as ["env","sh","-c",...], or an inline-code interpreter
    /// such as ["python3","-c",...], is flagged opaque the same way, and a
    /// daemon in no_shell mode rejects them all — prefer
    /// run/seq/alt/pipe/redirect over a shell).
    /// Rules: paths in chdir / redirect / with-stdin-from must be absolute; a
    /// stream may be redirected at most once along any path; with-stdin-from is
    /// allowed only on the first stage of a pipe; env keys must be shell
    /// variable names; a program word must not read as shell syntax (`FOO=bar`,
    /// or a reserved word such as `time`: name it by path); run-as names a
    /// user, never a `#uid`. Unknown keys are
    /// rejected at any depth (`unknown field …`), never silently ignored.
    /// Semantics to plan around: a `run` (`&&`) runs its steps in order and STOPS
    /// at the first failing step — the earlier steps have already run and their
    /// effects are committed, so make early steps idempotent (or put the
    /// riskiest / privileged step first) and do not blindly resubmit a failed
    /// plan; the response's per-stage exit codes show which steps ran (a skipped
    /// step reports exit -1) so you can resume from the failure instead. A `seq`
    /// (`;`) instead runs every step regardless of exit (a timeout / spawn
    /// failure still aborts). An `alt` (`||`) runs its steps until the first
    /// SUCCESS, continuing past failures — use it for `probe || fallback`. A
    /// privileged stage placed INSIDE a `pipe` cannot prompt for a sudo
    /// password; if it may need one, make it a standalone `run-as` stage rather
    /// than a pipe stage (or ensure passwordless sudo on the host).
    #[serde(default)]
    pub plan: Option<serde_json::Value>,

    /// Target host (omit for localhost)
    #[serde(default)]
    pub host: Option<String>,

    /// Timeout in milliseconds, max 600000. For privileged commands the default
    /// is 120000. For unprivileged commands the timeout is opt-in: if omitted,
    /// the call waits as long as the daemon needs (the 60s approval prompt and
    /// the executor's own bound still apply), so an approved-but-slow command is
    /// not falsely reported as timed out. Set it explicitly to bound either.
    #[serde(default)]
    pub timeout: Option<u64>,

    /// What this command does (shown in TUI prompt)
    #[serde(default)]
    pub description: Option<String>,

    /// Privilege escalation (default: true)
    #[serde(default = "crate::protocol::default_true")]
    pub privileged: bool,

    /// Environment variables
    #[serde(default)]
    pub env: Option<HashMap<String, String>>,

    /// Forward the local SSH agent to the command (unprivileged only).
    /// Requires the proxy session to have been started with `forward_agent: true`.
    /// Useful for `git clone` of private repos via SSH on a remote host.
    #[serde(default)]
    pub forward_agent: bool,

    /// Optional self-identification of the AI requester (e.g. your model
    /// name), shown to the human approver. It is always shown as `ai:<value>`,
    /// so a request through this server is always disclosed as AI-originated.
    #[serde(default)]
    pub requester: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct StartServerParams {
    /// Remote hostname (omit for localhost)
    #[serde(default)]
    pub host: Option<String>,

    /// Enable SSH agent forwarding on the tunnel so unprivileged commands
    /// that opt in (via execute's `forward_agent: true`) can authenticate
    /// to GitHub etc. with the user's local key. Ignored for local servers.
    #[serde(default)]
    pub forward_agent: bool,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct UpdateHostParams {
    /// Hostname to update
    pub host: String,

    /// Human-readable description of the host (e.g. "CI server")
    #[serde(default)]
    pub description: Option<String>,

    /// Operating system info (e.g. "Ubuntu 24.04")
    #[serde(default)]
    pub os: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct StopServerParams {
    /// Host whose daemon to stop (omit for the local daemon)
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct StatusParams {
    /// Host to check (omit to report the local daemon plus every known host)
    #[serde(default)]
    pub host: Option<String>,
}

// ---------------------------------------------------------------------------
// McpProxy — the MCP server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct McpProxy {
    tool_router: ToolRouter<Self>,
}

impl Default for McpProxy {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_router]
impl McpProxy {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        description = "Execute a command (or multi-stage pipeline) on a sudo-proxy host after a human approves it at that host's terminal. Provide `argv` for a single command or `pipeline` for piped stages (e.g. [[\"ls\", \"/tmp\"], [\"wc\", \"-l\"]]); `host` targets a remote daemon started via start_server (omit for localhost). Unprivileged commands on the local machine are refused — use your Bash tool, which applies the same controls. `timeout` is in milliseconds (max 600000); it defaults to 120000 for privileged commands but is opt-in for unprivileged ones (omitted = wait as long as the daemon needs, so an approved-but-slow command is not falsely timed out). Invisible/format characters (e.g. emoji variation selectors, zero-width or bidi controls) are removed from `description` before it is shown to the approver. Blocks until the human answers, then returns the final stage's stdout plus per-stage stderr and exit codes. Errors: 'Request denied by user.' if the human declines, a timeout error if unanswered within 60s, and 'sudo-proxy is not running' if the daemon is down — call start_server first."
    )]
    async fn execute(
        &self,
        Parameters(params): Parameters<ExecuteParams>,
    ) -> Result<CallToolResult, McpError> {
        if let Some(ref h) = params.host {
            if let Err(e) = crate::server::validate_host(h) {
                return Ok(error_result(format!("invalid host: {e}")));
            }
        }
        // Fold any loopback/self alias to the local target (C9), so a
        // self-target cannot route SSH-to-self around local policy.
        let target = normalize_host(params.host.as_deref());

        // Build the request from exactly one command form: a structured `plan`,
        // or the legacy `pipeline` / `argv`. The request is built before the
        // policy checks below so they can key off the plan's *effective*
        // privilege (a plan may escalate via a `run-as` node even with
        // `privileged: false`).
        let host_field = target.clone().unwrap_or_default();
        let req = match build_request(&params, host_field) {
            Ok(r) => r,
            Err(e) => return Ok(error_result(e)),
        };
        let effective_privileged = req.effective_privileged();

        if refuses_local_unprivileged(target.as_deref(), effective_privileged) {
            return Ok(error_result(
                "Refusing to run an unprivileged command on the local machine. \
                 Use your Bash tool instead — it applies the same controls without a \
                 second gate. sudo-proxy is for privilege escalation (privileged: true) \
                 and for commands on remote hosts."
                    .to_string(),
            ));
        }

        if params.forward_agent && effective_privileged {
            return Ok(error_result(
                "forward_agent is only allowed with privileged: false".to_string(),
            ));
        }

        let socket_path = socket_for_host(target.as_deref());
        // Issue #54: the wall-clock `timeout` is opt-in for unprivileged
        // commands (see `read_timeout_for`). A plan that escalates is treated as
        // privileged for the timeout default, too.
        let read_timeout = read_timeout_for(effective_privileged, params.timeout);

        if !socket_path.exists() {
            return Ok(error_result(format!(
                "sudo-proxy is not running (socket not found at {}). Call start_server first.",
                socket_path.display()
            )));
        }

        let host_name = target.clone().unwrap_or_else(|| "localhost".into());

        let result = send_request(&socket_path, &req, read_timeout).await;

        match result {
            Ok(resp) => {
                touch_host(&host_name, &resp.version);
                Ok(format_response(resp))
            }
            Err(e) => Ok(error_result(e)),
        }
    }

    #[tool(
        description = "Start a sudo-proxy approval daemon: with no `host`, opens a local terminal window running the approval TUI; with `host`, opens a terminal running SSH to that host with a Unix-socket tunnel so subsequent execute calls reach it. Idempotent: if the daemon (or tunnel) is already live it returns 'already running' without spawning anything. Blocks while polling for end-to-end socket readiness — up to 5s locally, up to 30s for remote tunnels — and returns as soon as the daemon answers. Set `forward_agent: true` to enable SSH agent forwarding for unprivileged remote commands (ignored locally); errors if no terminal emulator is found or the socket is not ready within the polling window."
    )]
    async fn start_server(
        &self,
        Parameters(params): Parameters<StartServerParams>,
    ) -> Result<CallToolResult, McpError> {
        if let Some(ref h) = params.host {
            if let Err(e) = crate::server::validate_host(h) {
                return Ok(error_result(format!("invalid host: {e}")));
            }
        }
        // A loopback/self alias starts the LOCAL daemon, not an SSH-to-self
        // tunnel (C9) — keeps `start_server` consistent with `execute` routing.
        let target = normalize_host(params.host.as_deref());
        let result = match &target {
            None => start_local().await,
            Some(host) => start_remote(host, params.forward_agent).await,
        };

        if let Ok(ref r) = result {
            if r.is_error != Some(true) {
                let host_name = target.unwrap_or_else(|| "localhost".into());
                touch_host(&host_name, "");
            }
        }

        result
    }

    #[tool(
        description = "Record or update metadata for a host in the sudo-proxy registry (~/.config/sudo-proxy/hosts.json), which is surfaced in this server's instructions and in status output. Partial update: only the `description` and/or `os` fields you provide are changed; omitted fields keep their current values. A `host` not yet in the registry is added automatically. Returns 'Updated host <name>'; errors only if the host name contains characters outside [A-Za-z0-9._@:-]."
    )]
    async fn update_host(
        &self,
        Parameters(params): Parameters<UpdateHostParams>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = crate::server::validate_host(&params.host) {
            return Ok(error_result(format!("invalid host: {e}")));
        }
        let mut config = HostsConfig::load();
        let info = config.hosts.entry(params.host.clone()).or_default();
        if let Some(desc) = params.description {
            info.description = desc;
        }
        if let Some(os) = params.os {
            info.os = os;
        }
        config.save();
        Ok(CallToolResult::success(vec![Content::text(format!(
            "Updated host {}",
            params.host
        ))]))
    }

    #[tool(
        description = "Stop a running sudo-proxy daemon: sends a stop request over its socket; the daemon prints a shutdown notice on its terminal (no approval prompt is required), exits, and its terminal window — and SSH tunnel, for remote hosts — closes. `host` selects a remote daemon started via start_server; omit it for the local one. Returns a non-error 'not running' message if no socket exists; on success, confirms after briefly polling for the socket to disappear and removes any stale tunnel socket. If the target runs a sudo-proxy version that predates remote stop, returns an error asking you to press q or Ctrl+C in that daemon's terminal instead."
    )]
    async fn stop_server(
        &self,
        Parameters(params): Parameters<StopServerParams>,
    ) -> Result<CallToolResult, McpError> {
        if let Some(ref h) = params.host {
            if let Err(e) = crate::server::validate_host(h) {
                return Ok(error_result(format!("invalid host: {e}")));
            }
        }
        let socket_path = socket_for_host(params.host.as_deref());
        let host_name = params.host.clone().unwrap_or_else(|| "localhost".into());

        if !socket_path.exists() {
            return Ok(CallToolResult::success(vec![Content::text(format!(
                "sudo-proxy is not running on {host_name} (no socket at {})",
                socket_path.display()
            ))]));
        }

        let req = Request::control(
            params.host.unwrap_or_default(),
            "sudo-proxy-mcp".to_string(),
            Action::Stop,
        );
        match send_request(&socket_path, &req, Some(CONTROL_TIMEOUT)).await {
            Ok(resp) if resp.status == Status::Ok => {
                // Wait for the daemon (and, remotely, the ssh tunnel) to go
                // away so a follow-up start_server doesn't race the old
                // socket. Best-effort: report success either way.
                for _ in 0..50 {
                    if !socket_path.exists() || !remote_socket_ready(&socket_path).await {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                // ssh may leave the local end of the -L forward behind.
                if socket_path.exists() && !remote_socket_ready(&socket_path).await {
                    let _ = std::fs::remove_file(&socket_path);
                }
                Ok(CallToolResult::success(vec![Content::text(format!(
                    "Stopped sudo-proxy on {host_name}."
                ))]))
            }
            Ok(resp) if is_pre_action_daemon(&resp) => {
                touch_host(&host_name, &resp.version);
                let ver = if resp.version.is_empty() {
                    "unknown"
                } else {
                    &resp.version
                };
                Ok(error_result(format!(
                    "{host_name} runs sudo-proxy {ver}, which predates remote stop. \
                     Press q or Ctrl+C in that daemon's terminal window to stop it."
                )))
            }
            Ok(resp) => Ok(format_response(resp)),
            Err(e) => Ok(error_result(e)),
        }
    }

    #[tool(
        description = "Report the status of sudo-proxy daemons without executing any command: with `host`, checks that one daemon; with no arguments, checks the local daemon plus every host in the registry. For each host it reports whether the socket exists and answers, the live daemon version (learned via a ping that needs no human approval), and registry metadata (description, OS, last connected). Read-only except for refreshing the registry's last-connected/version cache after a successful ping. Hosts that are down are reported as 'not running' — that is a normal result, not an error."
    )]
    async fn status(
        &self,
        Parameters(params): Parameters<StatusParams>,
    ) -> Result<CallToolResult, McpError> {
        let config = HostsConfig::load();
        // The registry key for the local daemon is "localhost" (written by
        // touch_host); it must be probed at the default socket, never at a
        // tunnel path.
        let own = crate::server::own_hostname();
        let targets: Vec<Option<String>> = match params.host {
            Some(h) => {
                if let Err(e) = crate::server::validate_host(&h) {
                    return Ok(error_result(format!("invalid host: {e}")));
                }
                // A loopback/self alias probes the local daemon, not a tunnel.
                vec![normalize_host(Some(&h))]
            }
            None => std::iter::once(None)
                .chain(
                    config
                        .hosts
                        .keys()
                        .filter(|h| !crate::server::is_local_host(h, &own))
                        .cloned()
                        .map(Some),
                )
                .collect(),
        };

        let mut lines = Vec::new();
        for target in targets {
            let name = target.clone().unwrap_or_else(|| "localhost".into());
            let mut line = format!("{name}: {}", probe_one(target.as_deref()).await);
            if let Some(info) = config.hosts.get(&name) {
                if !info.description.is_empty() {
                    line.push_str(&format!(" — {}", info.description));
                }
                if !info.os.is_empty() {
                    line.push_str(&format!(" ({})", info.os));
                }
                if !info.last_connected.is_empty() {
                    line.push_str(&format!(" [last: {}]", info.last_connected));
                }
            }
            lines.push(line);
        }
        Ok(CallToolResult::success(vec![Content::text(
            lines.join("\n"),
        )]))
    }
}

/// An old daemon (predating control actions) rejects a stop/ping request at
/// validation with this message — before any prompt — and its error response
/// still carries its version.
fn is_pre_action_daemon(resp: &Response) -> bool {
    resp.status == Status::Error
        && resp
            .message
            .as_deref()
            .is_some_and(|m| m.contains("pipeline must not be empty"))
}

/// One-host status probe: socket presence, readiness, then a live ping for
/// the daemon's version. The only mutation is the hosts.json cache refresh
/// after a successful exchange.
async fn probe_one(host: Option<&str>) -> String {
    let sock = socket_for_host(host);
    let name = host.unwrap_or("localhost");
    if !sock.exists() {
        return "not running (no socket)".into();
    }
    if !remote_socket_ready(&sock).await {
        return "socket present but not answering (stale?)".into();
    }
    let req = Request::control(
        host.unwrap_or_default().to_string(),
        "sudo-proxy-mcp".to_string(),
        Action::Ping,
    );
    match send_request(&sock, &req, Some(CONTROL_TIMEOUT)).await {
        Ok(resp) if resp.status == Status::Ok => {
            touch_host(name, &resp.version);
            let ver = if resp.version.is_empty() {
                "unknown"
            } else {
                &resp.version
            };
            format!("running (sudo-proxy {ver})")
        }
        Ok(resp) if is_pre_action_daemon(&resp) => {
            // The version is still learned from the error reply.
            touch_host(name, &resp.version);
            let ver = if resp.version.is_empty() {
                "unknown"
            } else {
                &resp.version
            };
            format!("running (sudo-proxy {ver}, predates ping)")
        }
        Ok(resp) => format!(
            "error: {}",
            resp.message.unwrap_or_else(|| "unknown error".into())
        ),
        Err(e) => format!("unreachable: {e}"),
    }
}

/// Render the MCP server's instructions block. Pure function over a
/// `HostsConfig` snapshot and a "is the sudo-proxy binary reachable?"
/// flag — the side-effectful pieces (config load, PATH lookup) live in
/// `get_info` so this layer stays testable.
///
/// The format is part of the MCP user-visible surface: it lands in every
/// Claude Code session's startup reminder. Changes here are observable
/// to the model and the operator.
pub fn build_instructions(config: &HostsConfig, have_proxy_binary: bool) -> String {
    let mut instructions = String::from(
        "Execute commands through sudo-proxy with human approval. \
         Call start_server first if sudo-proxy is not running, \
         then use execute to run commands.",
    );
    instructions.push_str(&format!(
        "\n\nThis sudo-proxy-mcp is version {}.",
        protocol::VERSION
    ));

    if !config.hosts.is_empty() {
        instructions.push_str("\n\nKnown hosts:");
        for (name, info) in &config.hosts {
            instructions.push_str(&format!("\n- {name}"));
            if !info.description.is_empty() {
                instructions.push_str(&format!(": {}", info.description));
            }
            if !info.os.is_empty() {
                instructions.push_str(&format!(" ({})", info.os));
            }
            if !info.version.is_empty() {
                instructions.push_str(&format!(" [sudo-proxy {}]", info.version));
            }
            if !info.last_connected.is_empty() {
                instructions.push_str(&format!(" [last: {}]", info.last_connected));
            }
        }
    }

    if !have_proxy_binary {
        instructions.push_str(
            "\n\nThe sudo-proxy binary is not installed. \
             See https://github.com/tarides/sudo-proxy#installation for setup instructions.",
        );
    }

    instructions
}

#[tool_handler]
impl ServerHandler for McpProxy {
    fn get_info(&self) -> ServerInfo {
        let config = HostsConfig::load();
        let have_proxy_binary =
            find_sibling_binary("sudo-proxy").is_some() || which("sudo-proxy").is_some();
        let instructions = build_instructions(&config, have_proxy_binary);

        ServerInfo {
            instructions: Some(instructions),
            capabilities: ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .build(),
            // Default's server_info comes from rmcp's own build env ("rmcp
            // 0.15.0"); report this crate's identity instead.
            server_info: Implementation {
                name: "sudo-proxy".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListResourcesResult, McpError>> + Send + '_ {
        std::future::ready(Ok(ListResourcesResult {
            meta: None,
            next_cursor: None,
            resources: vec![RawResource {
                uri: "sudo-proxy://hosts".into(),
                name: "known-hosts".into(),
                title: None,
                description: Some(
                    "Known sudo-proxy hosts with system info and last connection time".into(),
                ),
                mime_type: Some("application/json".into()),
                size: None,
                icons: None,
                meta: None,
            }
            .no_annotation()],
        }))
    }

    fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ReadResourceResult, McpError>> + Send + '_ {
        std::future::ready(if request.uri == "sudo-proxy://hosts" {
            let config = HostsConfig::load();
            let json = serde_json::to_string_pretty(&config).unwrap_or_else(|_| "{}".into());
            Ok(ReadResourceResult {
                contents: vec![ResourceContents::TextResourceContents {
                    uri: "sudo-proxy://hosts".into(),
                    mime_type: Some("application/json".into()),
                    text: json,
                    meta: None,
                }],
            })
        } else {
            Err(McpError::resource_not_found(
                format!("Unknown resource: {}", request.uri),
                None,
            ))
        })
    }
}

// ---------------------------------------------------------------------------
// start_server implementations
// ---------------------------------------------------------------------------

/// Probe a socket for end-to-end readiness, not just file presence.
///
/// `local_sock.exists()` is true as soon as `sudo-proxy` (local) binds
/// the listener — or, for `start_remote`, as soon as `ssh -L` sets up
/// the local end of the forward. In the remote case the local socket
/// exists *before* the remote daemon has bound its socket: SSH will
/// accept a local connect, attempt to open a remote channel, find no
/// listener on the remote socket, and close the local end. The window
/// is sub-second on a warm SSH connection but easily widens to several
/// seconds (cold key auth, ControlMaster setup, slow remote startup).
///
/// We distinguish the two states by *connecting* and then doing a small
/// read with a tight timeout:
///   - read timeout (no bytes available) → daemon is listening, ready
///   - read EOF / error → tunnel was opened then closed: not ready
///
/// A real daemon will never spontaneously emit bytes before receiving a
/// request, so a 100 ms quiet window is a reliable positive signal.
async fn remote_socket_ready(local_sock: &Path) -> bool {
    let mut stream =
        match tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(local_sock))
            .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                mcp_trace!("readiness: connect({}) failed: {e}", local_sock.display());
                return false;
            }
            Err(_) => {
                mcp_trace!("readiness: connect({}) timed out", local_sock.display());
                return false;
            }
        };

    let mut buf = [0u8; 1];
    match tokio::time::timeout(Duration::from_millis(100), stream.read(&mut buf)).await {
        Err(_) => true, // read timeout — peer is silently waiting → ready
        Ok(Ok(0)) => {
            mcp_trace!(
                "readiness: peer EOF on {} → not ready",
                local_sock.display()
            );
            false
        }
        Ok(Ok(_)) => {
            // A daemon should never speak first. Treat unexpected data
            // as "something is listening but it isn't us" — fail closed.
            mcp_trace!(
                "readiness: unexpected pre-request bytes on {}",
                local_sock.display()
            );
            false
        }
        Ok(Err(e)) => {
            mcp_trace!("readiness: read({}) failed: {e}", local_sock.display());
            false
        }
    }
}

async fn start_local() -> Result<CallToolResult, McpError> {
    let socket_path = default_socket_path();
    mcp_trace!("start_local: socket={}", socket_path.display());

    // If a live socket already exists, report it. A stale socket falls
    // through here and sudo-proxy cleans it up on start.
    if socket_path.exists() && remote_socket_ready(&socket_path).await {
        return Ok(CallToolResult::success(vec![Content::text(format!(
            "sudo-proxy is already running at {}",
            socket_path.display()
        ))]));
    }

    // Find the sudo-proxy binary next to our own executable, or in PATH
    let proxy_bin = find_sibling_binary("sudo-proxy").unwrap_or_else(|| "sudo-proxy".into());

    let terminal = find_terminal().map_err(|e| McpError::internal_error(e, None))?;

    let proxy_bin_str = proxy_bin.to_string_lossy().into_owned();

    let mut cmd = std::process::Command::new(&terminal);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    scrub_launcher_terminal(&mut cmd);
    // Pass the proxy binary as a separate argv element so the terminal exec
    // path never goes through `sh -c`. This closes a command-injection
    // vector when user-controlled fields ever land in this code path.
    match terminal.as_str() {
        "gnome-terminal" => {
            cmd.args(["--", proxy_bin_str.as_str()]);
        }
        _ => {
            cmd.args(["-e", proxy_bin_str.as_str()]);
        }
    }

    cmd.spawn()
        .map_err(|e| McpError::internal_error(format!("spawn terminal: {e}"), None))?;

    // Wait for socket to be actively listening (not just file-present).
    // A stale socket file from a previous crashed daemon would otherwise
    // satisfy `exists()` immediately and let us return success before the
    // new daemon has bound. Up to 5 s total.
    let start = std::time::Instant::now();
    for tick in 0..50 {
        if socket_path.exists() && remote_socket_ready(&socket_path).await {
            mcp_trace!(
                "start_local: ready after {} ms ({} ticks)",
                start.elapsed().as_millis(),
                tick + 1
            );
            return Ok(CallToolResult::success(vec![Content::text(format!(
                "sudo-proxy started in terminal at {}",
                socket_path.display()
            ))]));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    Ok(error_result(format!(
        "Terminal opened but socket not ready after 5s at {}. {REFUSAL_HINT}",
        socket_path.display()
    )))
}

async fn start_remote(host: &str, forward_agent: bool) -> Result<CallToolResult, McpError> {
    let local_sock = crate::server::remote_socket_path(host);
    mcp_trace!(
        "start_remote: host={host} local_sock={} forward_agent={forward_agent}",
        local_sock.display()
    );

    // Check if tunnel already exists and end-to-end ready (remote daemon
    // is bound, not just the SSH forward).
    if local_sock.exists() {
        if remote_socket_ready(&local_sock).await {
            return Ok(CallToolResult::success(vec![Content::text(format!(
                "SSH tunnel to {host} is already active at {}",
                local_sock.display()
            ))]));
        }
        let _ = std::fs::remove_file(&local_sock);
    }

    // Find the sudo-proxy binary next to our own executable, or in PATH
    let proxy_bin = find_sibling_binary("sudo-proxy").unwrap_or_else(|| "sudo-proxy".into());

    let terminal = find_terminal().map_err(|e| McpError::internal_error(e, None))?;

    let proxy_bin_str = proxy_bin.to_string_lossy().into_owned();

    let mut cmd = std::process::Command::new(&terminal);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    scrub_launcher_terminal(&mut cmd);
    // Pass argv directly to the terminal — never through `sh -c`. The host
    // string is caller-controlled (via the MCP tool) and shell-interpolating
    // it would let a peer execute arbitrary commands inside the spawned
    // terminal without the TUI approval gate. validate_host has already
    // rejected anything outside [A-Za-z0-9._@:-], so this is defence in depth.
    let mut proxy_args: Vec<&str> = vec![proxy_bin_str.as_str(), "--host", host];
    if forward_agent {
        proxy_args.push("--forward-agent");
    }
    match terminal.as_str() {
        "gnome-terminal" => {
            let mut full = vec!["--"];
            full.extend(proxy_args.iter().copied());
            cmd.args(&full);
        }
        _ => {
            let mut full = vec!["-e"];
            full.extend(proxy_args.iter().copied());
            cmd.args(&full);
        }
    }

    cmd.spawn()
        .map_err(|e| McpError::internal_error(format!("spawn terminal: {e}"), None))?;

    // Wait for the tunnel to be end-to-end ready. The local socket file
    // appears as soon as ssh -L binds (well before the remote daemon
    // has bound its socket); just checking exists() lets the first
    // execute hit a tunnel whose remote end isn't there yet, get
    // immediate EOF, and triggers the user-visible "blank window,
    // Claude keeps retrying" failure. Probe instead.
    let start = std::time::Instant::now();
    for tick in 0..300 {
        if local_sock.exists() && remote_socket_ready(&local_sock).await {
            mcp_trace!(
                "start_remote: tunnel to {host} ready after {} ms ({} ticks)",
                start.elapsed().as_millis(),
                tick + 1
            );
            return Ok(CallToolResult::success(vec![Content::text(format!(
                "SSH tunnel to {host} established at {}",
                local_sock.display()
            ))]));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    Ok(error_result(format!(
        "Terminal opened for SSH to {host} but tunnel socket not ready after 30s. {REFUSAL_HINT}"
    )))
}

/// Appended to a start timeout: the most likely silent cause since 1.2.2.
const REFUSAL_HINT: &str =
    "If the window says sudo-proxy refused to start because other processes \
can type into its terminal (GHSA-cpmp-67wf-gwmx), ask the user to start `sudo-proxy` themselves \
in a terminal of their own (outside tmux/screen, on Wayland); this tool will then find it running. \
Do not start it yourself with --allow-injectable-tty: that flag is for the user to decide.";

/// Prepare the environment of the terminal that will host the daemon. The
/// new window is not a pane of the launcher's multiplexer or emulator, so
/// variables describing the launcher's terminal are removed: otherwise the
/// daemon's injectable-terminal check would refuse on a stale `$TMUX`.
/// What the new window really exposes (X11, its own emulator) the daemon
/// still detects. The hold variable keeps the window open on refusal.
fn scrub_launcher_terminal(cmd: &mut std::process::Command) {
    for v in crate::ttyguard::INHERITED_TERMINAL_VARS {
        cmd.env_remove(v);
    }
    cmd.env(crate::ttyguard::HOLD_ENV, "1");
}

// ---------------------------------------------------------------------------
// Socket communication
// ---------------------------------------------------------------------------

/// Per-phase timeout for connect and write operations.
const PHASE_TIMEOUT: Duration = Duration::from_secs(5);

async fn send_request(
    socket_path: &Path,
    req: &Request,
    read_timeout: Option<Duration>,
) -> Result<Response, String> {
    // Bounded retry on transient EOF — the SSH `-L` forward accepts a
    // local connect before the remote daemon has bound the remote
    // socket, in which case the channel-open fails and we read 0 bytes.
    // Up to ~2 s of 200 ms retries closes that window without delaying
    // a genuinely-dead remote (the next attempt still surfaces the
    // existing error).
    const EOF_RETRY_BUDGET: Duration = Duration::from_secs(2);
    const EOF_RETRY_INTERVAL: Duration = Duration::from_millis(200);
    let retry_deadline = tokio::time::Instant::now() + EOF_RETRY_BUDGET;
    let mut eof_retries = 0u32;

    loop {
        match send_request_once(socket_path, req, read_timeout).await {
            Ok(resp) => {
                if eof_retries > 0 {
                    mcp_trace!("send_request: succeeded after {eof_retries} eof-retry");
                }
                return Ok(resp);
            }
            Err(SendError::TransientEof) if tokio::time::Instant::now() < retry_deadline => {
                eof_retries += 1;
                mcp_trace!("send_request: eof-retry #{eof_retries} (transient EOF)");
                tokio::time::sleep(EOF_RETRY_INTERVAL).await;
                continue;
            }
            Err(SendError::TransientEof) => {
                return Err(format!(
                    "server closed connection without response (after {eof_retries} retries)"
                ));
            }
            Err(SendError::Hard(msg)) => return Err(msg),
        }
    }
}

enum SendError {
    /// Server closed the connection before sending a response. On an
    /// SSH-forwarded socket this typically means the remote daemon
    /// hadn't bound the remote socket yet; the next attempt may succeed.
    TransientEof,
    /// Anything else — propagate verbatim to the caller.
    Hard(String),
}

async fn send_request_once(
    socket_path: &Path,
    req: &Request,
    read_timeout: Option<Duration>,
) -> Result<Response, SendError> {
    // `None` means "wait as long as the daemon needs" (issue #54, unprivileged).
    // Connect/write below still have their own PHASE_TIMEOUT, so only the read —
    // the phase that waits on the human and the command — can be unbounded.
    let deadline = read_timeout.map(|t| tokio::time::Instant::now() + t);

    // Phase 1: Connect (5s — if a Unix socket takes longer, the tunnel is dead)
    let stream = tokio::time::timeout(PHASE_TIMEOUT, UnixStream::connect(socket_path))
        .await
        .map_err(|_| {
            SendError::Hard(format!(
                "connect timed out after {}s — tunnel to {} may be dead, try restarting the server",
                PHASE_TIMEOUT.as_secs(),
                socket_path.display()
            ))
        })?
        .map_err(|e| SendError::Hard(format!("connect to {}: {e}", socket_path.display())))?;

    let (read, mut write) = stream.into_split();

    // Phase 2: Write (5s)
    let json =
        serde_json::to_string(req).map_err(|e| SendError::Hard(format!("serialize: {e}")))?;
    let write_result: Result<(), SendError> = tokio::time::timeout(PHASE_TIMEOUT, async {
        write
            .write_all(format!("{json}\n").as_bytes())
            .await
            .map_err(|e| {
                // A broken pipe on write is the SSH-channel-closed signal
                // surfacing on the write side instead of the read side.
                if e.kind() == std::io::ErrorKind::BrokenPipe {
                    SendError::TransientEof
                } else {
                    SendError::Hard(format!("write: {e}"))
                }
            })?;
        write
            .flush()
            .await
            .map_err(|e| SendError::Hard(format!("flush: {e}")))?;
        Ok(())
    })
    .await
    .map_err(|_| {
        SendError::Hard(format!(
            "write timed out after {}s — server at {} may be unresponsive",
            PHASE_TIMEOUT.as_secs(),
            socket_path.display()
        ))
    })?;
    write_result?;

    // Phase 3: Read. With a deadline, wait the remaining budget; without one
    // (opt-in-timeout unprivileged request), wait indefinitely for the daemon's
    // response — the daemon always answers (approve → exec → respond, deny, or
    // the 60 s prompt timeout) or drops the connection (surfaced as EOF below).
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    match deadline {
        Some(dl) => {
            let remaining = dl
                .saturating_duration_since(tokio::time::Instant::now())
                .max(Duration::from_secs(1)); // at least 1s
            tokio::time::timeout(remaining, reader.read_line(&mut line))
                .await
                .map_err(|_| {
                    SendError::Hard(format!(
                        "server did not respond within {}s — it may be busy with another command or waiting for user approval",
                        remaining.as_secs()
                    ))
                })?
                .map_err(|e| SendError::Hard(format!("read: {e}")))?;
        }
        None => {
            reader
                .read_line(&mut line)
                .await
                .map_err(|e| SendError::Hard(format!("read: {e}")))?;
        }
    }

    if line.is_empty() {
        return Err(SendError::TransientEof);
    }

    let trimmed = line.trim();
    serde_json::from_str::<Response>(trimmed).map_err(|e| {
        // Lenient peek: even if the response is structurally invalid, the
        // version field is usually a top-level string and can still be
        // extracted to make skew obvious in the diagnostic.
        let peer_ver = serde_json::from_str::<serde_json::Value>(trimmed)
            .ok()
            .as_ref()
            .and_then(|v| v.get("version"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        SendError::Hard(format!(
            "parse response from sudo-proxy {peer_ver} (client sudo-proxy-mcp {}): {e}",
            protocol::VERSION
        ))
    })
}

// ---------------------------------------------------------------------------
// Response formatting
// ---------------------------------------------------------------------------

fn format_response(resp: Response) -> CallToolResult {
    match resp.status {
        Status::Ok => {
            let exit_code = resp.exit_code();
            let stdout = decode_b64(resp.stdout.as_deref());
            let multi_stage = resp.stages.len() > 1;

            let mut parts = Vec::new();
            if !stdout.is_empty() {
                parts.push(stdout);
            }

            for (i, stage) in resp.stages.iter().enumerate() {
                let stderr = decode_b64(Some(&stage.stderr));
                if !stderr.is_empty() {
                    let label = if multi_stage {
                        format!("[stderr stage {i}]")
                    } else {
                        "[stderr]".to_string()
                    };
                    parts.push(format!("{label}\n{stderr}"));
                }
            }

            if parts.is_empty() || exit_code != 0 {
                if multi_stage {
                    let codes: Vec<String> = resp
                        .stages
                        .iter()
                        .map(|s| s.exit_code.to_string())
                        .collect();
                    parts.push(format!("[exit codes: {}]", codes.join(", ")));
                } else {
                    parts.push(format!("[exit code: {exit_code}]"));
                }
            }

            CallToolResult {
                content: parts.into_iter().map(Content::text).collect(),
                structured_content: None,
                is_error: Some(exit_code != 0),
                meta: None,
            }
        }
        Status::Denied => error_result("Request denied by user.".to_string()),
        Status::Timeout => error_result("Request timed out waiting for user approval.".to_string()),
        Status::Error => {
            let msg = resp.message.unwrap_or_else(|| "unknown error".to_string());
            let server_ver = if resp.version.is_empty() {
                "unknown".to_string()
            } else {
                resp.version
            };
            error_result(format!(
                "Error from sudo-proxy {server_ver} (client sudo-proxy-mcp {}): {msg}",
                protocol::VERSION
            ))
        }
    }
}

fn error_result(msg: String) -> CallToolResult {
    CallToolResult {
        content: vec![Content::text(msg)],
        structured_content: None,
        is_error: Some(true),
        meta: None,
    }
}

fn decode_b64(s: Option<&str>) -> String {
    s.and_then(|v| B64.decode(v).ok())
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

/// Normalize a caller-supplied `host` to the routing target: `None` for the
/// local daemon — including any loopback or self alias — and `Some(h)` for a
/// genuine remote. Folding self-aliases to `None` is the C9 half of invariant
/// G7: it stops `execute(host="127.0.0.1")` (or `::1`, or this machine's own
/// hostname) from opening an SSH-to-self tunnel that would route around local
/// policy and the Bash-delegation refusal.
fn normalize_host(host: Option<&str>) -> Option<String> {
    let own = crate::server::own_hostname();
    match host {
        Some(h) if !crate::server::is_local_host(h, &own) => Some(h.to_string()),
        _ => None,
    }
}

/// Delegate-to-Bash (G7): an unprivileged command on the local machine is
/// refused — the agent's own Bash tool already applies the same controls, so
/// sudo-proxy running it would only be a second, weaker gate. sudo-proxy is
/// for privilege escalation and for remote hosts. `target` is the
/// [`normalize_host`]d host: `None` for the local machine.
fn refuses_local_unprivileged(target: Option<&str>, effective_privileged: bool) -> bool {
    target.is_none() && !effective_privileged
}

fn socket_for_host(host: Option<&str>) -> PathBuf {
    // Defence-in-depth: even if a caller reaches this with an un-normalized
    // self-alias, resolve it to the local socket rather than a tunnel path.
    match normalize_host(host) {
        None => default_socket_path(),
        Some(h) => crate::server::remote_socket_path(&h),
    }
}

fn find_sibling_binary(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join(name);
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

fn find_terminal() -> Result<String, String> {
    for name in [
        "x-terminal-emulator",
        "gnome-terminal",
        "konsole",
        "xfce4-terminal",
        "xterm",
    ] {
        if which(name).is_some() {
            return Ok(name.to_string());
        }
    }
    Err("no terminal emulator found (tried x-terminal-emulator, gnome-terminal, konsole, xfce4-terminal, xterm)".to_string())
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var("PATH").ok()?.split(':').find_map(|dir| {
        let path = PathBuf::from(dir).join(name);
        if path.is_file() {
            Some(path)
        } else {
            None
        }
    })
}

fn touch_host(host: &str, version: &str) {
    let mut config = HostsConfig::load();
    config.touch(host);
    config.record_version(host, version);
    config.save();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue #86: the MCP `description` loses every forbidden prompt character
    /// before it becomes `reason`, so the daemon's widened gate never rejects
    /// an agent's emoji-presentation or zero-width text; printable non-ASCII
    /// is kept.
    #[test]
    fn description_is_sanitised_of_forbidden_chars() {
        assert_eq!(
            sanitize_description("Restart nginx \u{26a0}\u{fe0f}"),
            "Restart nginx \u{26a0}"
        );
        assert_eq!(sanitize_description("a\u{200b}b\u{2065}c"), "abc");
        let benign = "café 漢字 → 🙂";
        assert_eq!(sanitize_description(benign), benign);
        for s in [
            "x\u{1b}[2J\ny",
            "\u{feff}bom\u{ad}\u{2028}\u{e0041}\u{85}",
            "Restart nginx \u{26a0}\u{fe0f}",
        ] {
            assert!(!protocol::has_dangerous_chars(&sanitize_description(s)));
        }
    }

    /// The routing contract behind C9 and the Bash-delegation refusal: a
    /// loopback/self alias resolves to the local target (`None`), a genuine
    /// remote stays `Some`. (The full self/loopback classification, including
    /// the own-hostname cases, is covered exhaustively by `is_local_host` in
    /// `server.rs`; here we only pin the None/Some routing decision.)
    /// Issue #54: the client-side read timeout is opt-in for unprivileged
    /// commands, kept for privileged, and an explicit value is always honored
    /// (and clamped).
    #[test]
    fn read_timeout_is_opt_in_for_unprivileged() {
        // Unprivileged, no explicit timeout -> unbounded (daemon-bounded).
        assert_eq!(read_timeout_for(false, None), None);
        // Privileged, no explicit timeout -> default bound.
        assert_eq!(
            read_timeout_for(true, None),
            Some(Duration::from_millis(DEFAULT_TIMEOUT_MS))
        );
        // An explicit timeout is honored for both, and clamped to the max.
        assert_eq!(
            read_timeout_for(false, Some(5_000)),
            Some(Duration::from_millis(5_000))
        );
        assert_eq!(
            read_timeout_for(true, Some(5_000)),
            Some(Duration::from_millis(5_000))
        );
        assert_eq!(
            read_timeout_for(false, Some(u64::MAX)),
            Some(Duration::from_millis(MAX_TIMEOUT_MS))
        );
    }

    #[test]
    fn mcp_requester_is_always_in_the_ai_namespace() {
        assert_eq!(mcp_requester(None), "ai");
        assert_eq!(mcp_requester(Some("")), "ai");
        assert_eq!(mcp_requester(Some("  ")), "ai");
        assert_eq!(mcp_requester(Some("ai")), "ai");
        assert_eq!(mcp_requester(Some("ai:")), "ai");
        assert_eq!(mcp_requester(Some("claude-opus-5-5")), "ai:claude-opus-5-5");
        assert_eq!(mcp_requester(Some("ai:claude")), "ai:claude");
        assert_eq!(mcp_requester(Some("human")), "ai:human");
        assert_eq!(mcp_requester(Some("aix")), "ai:aix");
    }

    /// An agent on another machine drives a daemon reached through its own
    /// tunnel (#101: `host: "workstation"`, `privileged: false`). Only the
    /// local machine is delegated to the agent's Bash tool.
    #[test]
    fn remote_unprivileged_request_is_not_refused() {
        let refused = |host: Option<&str>, privileged| {
            refuses_local_unprivileged(normalize_host(host).as_deref(), privileged)
        };
        assert!(!refused(Some("workstation"), false));
        assert!(!refused(Some("workstation"), true));
        for local in [
            None,
            Some("localhost"),
            Some("user@localhost"),
            Some("127.0.0.1"),
        ] {
            assert!(refused(local, false), "{local:?}");
            assert!(!refused(local, true), "{local:?}");
        }
    }

    /// `execute(host=NAME)` dials this path: users end their own `ssh -R` or
    /// `ssh -L` tunnel there (docs/usage.md), so renaming it breaks them.
    #[test]
    fn remote_host_socket_is_the_tunnel_endpoint() {
        assert_eq!(
            socket_for_host(Some("workstation")),
            default_socket_path().with_file_name("sudo-proxy-workstation.sock")
        );
        assert_eq!(socket_for_host(Some("localhost")), default_socket_path());
    }

    #[test]
    fn normalize_host_folds_loopback_to_local() {
        assert_eq!(normalize_host(None), None);
        assert_eq!(normalize_host(Some("localhost")), None);
        assert_eq!(normalize_host(Some("127.0.0.1")), None);
        assert_eq!(normalize_host(Some("127.0.0.9")), None);
        assert_eq!(normalize_host(Some("::1")), None);
        assert_eq!(normalize_host(Some("user@localhost")), None);
        // Genuine remotes and self-alias dodges route remote.
        assert_eq!(
            normalize_host(Some("example.com")),
            Some("example.com".to_string())
        );
        assert_eq!(
            normalize_host(Some("127.0.0.1.evil.com")),
            Some("127.0.0.1.evil.com".to_string())
        );
    }
}
