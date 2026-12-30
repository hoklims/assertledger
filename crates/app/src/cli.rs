use std::ffi::OsString;

use clap::{Arg, Command, value_parser};

/// The command `units::dispatch` gets when argv names no subcommand.
pub(crate) const ROOT: &str = "cli";

const SUBCOMMANDS: &[&str] = &[
    "analyze",
    "audit",
    "benchmark",
    "benchmark-acquire",
    "benchmark-acquire-replay",
    "benchmark-replay",
    "check",
    "connect",
    "corpus-allocate",
    "corpus-allocation-replay",
    "corpus-evaluate-holdout",
    "corpus-evaluate-public",
    "corpus-experiment-replay",
    "corpus-status",
    "demo",
    "disconnect",
    "doctor",
    "explain",
    "export",
    "export-replay",
    "hook",
    "import-witness",
    "init",
    "install",
    "mcp",
    "plug",
    "prompt",
    "profile",
    "profile-replay",
    "profile-v2",
    "profile-v2-replay",
    "provider",
    "qualification-ci",
    "qualification-plan",
    "qualification-replay",
    "qualify",
    "replay",
    "schema",
    "setup",
    "start",
    "status",
    "uninstall",
    "unplug",
    "verify",
    "version",
    "view",
    "watch",
];

fn rest() -> Arg {
    Arg::new("args")
        .num_args(0..)
        .trailing_var_arg(true)
        .allow_hyphen_values(true)
        .value_parser(value_parser!(OsString))
}

/// Routes argv to a standalone Rust subcommand handler.
pub(crate) fn command() -> Command {
    let mut cmd = Command::new(ROOT)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .args_conflicts_with_subcommands(true)
        .arg(rest());
    for &name in SUBCOMMANDS {
        cmd = cmd.subcommand(Command::new(name).disable_help_flag(true).arg(rest()));
    }
    cmd
}
