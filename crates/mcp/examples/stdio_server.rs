//! Minimal stdio MCP server binary example for interoperability verification
//! against `@modelcontextprotocol/client@2.4.0` (`src/mcp/stdio.ts`).

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;

use assertledger_mcp::{McpCliError, parse_mcp_cli_args, serve_stdio};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "AssertLedger MCP error: {err}");
            return ExitCode::from(1);
        }
    };
    let options = match parse_mcp_cli_args(&args, &cwd) {
        Ok(opts) => opts,
        Err(McpCliError::Usage) => {
            let _ = writeln!(
                std::io::stderr(),
                "Usage: assertledger mcp [--root <dir>] [--allow-unsafe-execution]"
            );
            return ExitCode::from(64);
        }
        Err(McpCliError::RootNotDirectory(msg)) => {
            let _ = writeln!(std::io::stderr(), "AssertLedger MCP error: {msg}");
            return ExitCode::from(4);
        }
    };
    if let Err(err) = serve_stdio(options).await {
        let _ = writeln!(std::io::stderr(), "AssertLedger MCP error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
