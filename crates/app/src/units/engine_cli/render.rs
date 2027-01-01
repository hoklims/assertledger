//! Human-readable renderers for verify, demo, doctor, check dry-run, and interactive prompts.

use assertledger_mcp::handlers::normalize_js_numbers;

use super::*;

pub(super) fn serialize_manifest_json(value: &Value) -> Result<String, String> {
    let mut normalized = value.clone();
    normalize_js_numbers(&mut normalized);
    serde_json::to_string(&normalized).map_err(|err| err.to_string())
}

pub(super) fn manifest_candidate_rows(manifest: &Value) -> Vec<Vec<String>> {
    let selected: HashSet<&str> = manifest
        .get("decision")
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut rows = Vec::new();
    if let Some(candidates) = manifest.get("candidates").and_then(Value::as_array) {
        for cand in candidates {
            let id = cand.get("id").and_then(Value::as_str).unwrap_or("-");
            let status = if selected.contains(id) {
                "SELECTED"
            } else {
                "REJECTED"
            };
            let files = cand
                .get("files")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|f| f.get("path").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());
            rows.push(vec![id.to_string(), status.to_string(), files]);
        }
    }
    rows
}

pub(super) fn manifest_world_rows(manifest: &Value) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    if let Some(worlds) = manifest.get("worlds").and_then(Value::as_array) {
        for world in worlds {
            let id = world.get("id").and_then(Value::as_str).unwrap_or("-");
            let kind = world.get("kind").and_then(Value::as_str).unwrap_or("-");
            let required = world
                .get("required")
                .and_then(Value::as_bool)
                .map(|b| if b { "yes" } else { "no" })
                .unwrap_or("-");
            rows.push(vec![id.to_string(), kind.to_string(), required.to_string()]);
        }
    }
    rows
}

pub(super) fn render_verify_human(
    manifest: &Value,
    use_color: bool,
    report_html: Option<&Path>,
) -> String {
    let style = Style::new(use_color);
    let status = manifest
        .get("decision")
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN");
    let mut lines = vec![style.verdict_header("AssertLedger verify", status)];

    let candidate_rows = manifest_candidate_rows(manifest);
    if !candidate_rows.is_empty() {
        lines.push(style.table(&["Candidate", "Decision", "Files"], &candidate_rows));
    }
    let world_rows = manifest_world_rows(manifest);
    if !world_rows.is_empty() {
        lines.push(style.table(&["World", "Kind", "Required"], &world_rows));
    }
    let reason_codes: Vec<&str> = manifest
        .get("decision")
        .and_then(|d| d.get("reasonCodes"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !reason_codes.is_empty() {
        lines.push(format!("Reason codes: {}", reason_codes.join(", ")));
    }
    if let Some(decision_digest) = manifest.get("decisionDigest").and_then(Value::as_str) {
        lines.push(format!("Decision digest: {decision_digest}"));
    }
    if let Some(artifact_digest) = manifest.get("artifactDigest").and_then(Value::as_str) {
        lines.push(format!("Artifact digest: {artifact_digest}"));
    }
    if let Some(path) = report_html {
        lines.push(format!("Proof Explorer HTML: {}", path.display()));
    }
    lines.push(style.tip(
        "run 'assertledger view <manifest.json> --open' to inspect interactively (or pass '--json' to save a manifest)",
    ));
    format!("{}\n", lines.join("\n"))
}

pub(super) fn render_demo_human(
    result: &FixtureDemoResult,
    manifest: Option<&Value>,
    use_color: bool,
    report_html: Option<&Path>,
) -> String {
    let style = Style::new(use_color);
    let mut lines = vec![style.verdict_header("AssertLedger demo", &result.status)];
    if let Some(manifest) = manifest {
        let candidate_rows = manifest_candidate_rows(manifest);
        if !candidate_rows.is_empty() {
            lines.push(style.table(&["Candidate", "Decision", "Files"], &candidate_rows));
        }
        let world_rows = manifest_world_rows(manifest);
        if !world_rows.is_empty() {
            lines.push(style.table(&["World", "Kind", "Required"], &world_rows));
        }
    }
    lines.push(format!("Demo status: {}", result.status));
    lines.push(format!(
        "Selected candidates: {}",
        result.selected_candidate_ids.join(", ")
    ));
    lines.push(format!("Reason codes: {}", result.reason_codes.join(", ")));
    lines.push(format!("Artifact digest: {}", result.artifact_digest));
    lines.push(format!("Limit: {}", result.limitation));
    if let Some(path) = report_html {
        lines.push(format!("Proof Explorer HTML: {}", path.display()));
    } else {
        lines.push(style.tip(
            "pass '--report-html report.html' or run 'assertledger view <manifest.json> --open' to inspect interactively",
        ));
    }
    format!("{}\n", lines.join("\n"))
}

pub(super) fn render_check_dry_run_human(plan: &Value, use_color: bool) -> String {
    let style = Style::new(use_color);
    let base_tests = plan
        .get("baseTests")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let mut rows = vec![
        vec![
            "Repository".to_string(),
            plan.get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Before".to_string(),
            plan.get("before")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "After".to_string(),
            plan.get("after")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Neutral".to_string(),
            plan.get("neutral")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Neutral reason".to_string(),
            plan.get("neutralReason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Regression test".to_string(),
            plan.get("test")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec!["Base tests".to_string(), base_tests],
        vec![
            "Output dir".to_string(),
            plan.get("out")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Execution mode".to_string(),
            plan.get("executionMode")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Proof mode".to_string(),
            if plan
                .get("requiredAttempts")
                .and_then(Value::as_u64)
                .is_some_and(|n| n < 2)
                || plan.get("proofMode").and_then(Value::as_str) == Some("dev")
            {
                format!("dev {}", brief::DEV_MODE_MANIFEST_LABEL)
            } else {
                "release (2 attempts)".to_string()
            },
        ],
    ];
    if let Some(image) = plan.get("containerImage").and_then(Value::as_str) {
        rows.push(vec!["Container image".to_string(), image.to_string()]);
    }
    let lines = [
        style.verdict_header("AssertLedger check", "DRY_RUN"),
        style.table(&["Parameter", "Value"], &rows),
        "No tests executed. Re-run without --dry-run and pass --container-image or --allow-unsafe-execution to run."
            .to_string(),
    ];
    format!("{}\n", lines.join("\n"))
}

pub(super) fn render_runtime_doctor_text(
    result: &RuntimeDoctorResult,
    stdout: &mut impl Write,
    use_color: bool,
) {
    let style = Style::new(use_color);
    let reasons = if result.reason_codes.is_empty() {
        "none".to_string()
    } else {
        result.reason_codes.join(", ")
    };
    let _ = writeln!(
        stdout,
        "{}",
        style.verdict_header("AssertLedger doctor (runtime)", &result.status)
    );
    let _ = writeln!(stdout, "Runtime status: {}", result.status);
    let _ = writeln!(stdout, "Execution mode: {}", result.execution_mode);
    let _ = writeln!(
        stdout,
        "Adapter: {}",
        result.adapter.as_deref().unwrap_or("not checked")
    );
    let _ = writeln!(
        stdout,
        "Node.js: {}",
        result.node_version.as_deref().unwrap_or("not checked")
    );
    let _ = writeln!(stdout, "Reason codes: {reasons}");
    if !result.checks.is_empty() {
        let rows: Vec<Vec<String>> = result
            .checks
            .iter()
            .map(|c| {
                let summary = match &c.next_action {
                    Some(na) if !na.is_empty() => format!("{} Next: {na}", c.summary),
                    _ => c.summary.clone(),
                };
                vec![c.status.clone(), c.id.clone(), summary]
            })
            .collect();
        let _ = writeln!(
            stdout,
            "{}",
            style.table(&["Status", "Check", "Detail"], &rows)
        );
    }
    for limitation in &result.limitations {
        let _ = writeln!(stdout, "Limit: {limitation}");
    }
}

pub(super) fn extract_ready_config_summary(
    result: &Value,
) -> (Option<String>, Option<String>, Option<usize>) {
    let det = result.get("detections").and_then(Value::as_object);
    let framework = det
        .and_then(|d| d.get("framework"))
        .and_then(Value::as_str)
        .map(String::from);
    let package_manager = det
        .and_then(|d| d.get("packageManager"))
        .and_then(Value::as_str)
        .map(String::from);
    let base_test_count = result
        .get("files")
        .and_then(Value::as_array)
        .and_then(|files| {
            files
                .iter()
                .find(|f| f.get("path").and_then(Value::as_str) == Some(INIT_CONFIG_FILE))
        })
        .and_then(|f| f.get("content").and_then(Value::as_str))
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|cfg| {
            cfg.get("adapter")
                .and_then(|a| a.get("baseTestFiles"))
                .and_then(Value::as_array)
                .map(Vec::len)
        });
    (framework, package_manager, base_test_count)
}

fn push_doctor_step(
    lines: &mut Vec<String>,
    style: Style,
    label: &str,
    cmd: String,
    is_prompt: bool,
) {
    let rendered_cmd = if is_prompt {
        style.dim(&cmd)
    } else {
        style.cyan(&cmd)
    };
    lines.push(format!(
        "  {} {:<36} {}",
        style.bold_cyan("→"),
        label,
        rendered_cmd
    ));
}

fn format_ready_recap(result: &Value, lang: Lang, style: Style) -> Option<String> {
    let (framework, package_manager, base_test_count) = extract_ready_config_summary(result);
    let fw = framework?;
    let mut details = Vec::new();
    if let Some(pm) = package_manager {
        details.push(pm);
    }
    if let Some(count) = base_test_count {
        details.push(match lang {
            Lang::Fr => format!("{count} fichier(s) de test de reference"),
            Lang::En => format!("{count} base test file(s)"),
        });
    }
    let suffix = if details.is_empty() {
        String::new()
    } else {
        format!(" ({})", details.join(" · "))
    };
    let recap = match lang {
        Lang::Fr => format!("  Pret : {fw}{suffix}"),
        Lang::En => format!("  Ready: {fw}{suffix}"),
    };
    Some(style.dim(&recap))
}

pub(super) fn render_doctor_post_ready_guidance(
    root: &Path,
    root_display: &str,
    result: &Value,
    init_create_cmd: Option<&str>,
    lang: Lang,
    style: Style,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(recap) = format_ready_recap(result, lang, style) {
        lines.push(recap);
    }

    let repo_arg = quote_cli_display_arg(root_display);
    let repo_prefix = if root_display == "." {
        String::new()
    } else {
        format!(" {repo_arg}")
    };
    let lang_flag = match lang {
        Lang::Fr => "--lang fr",
        Lang::En => "--lang en",
    };

    let config_on_disk = root.join(INIT_CONFIG_FILE).is_file();
    let gate_enabled = read_plug_gate_status(root);
    let gate_flag = if gate_enabled { " --gate" } else { "" };
    let plug_preview =
        plug_repository_with_gate(root, HarnessSelection::Auto, false, gate_enabled).ok();
    let plug_has_conflict = plug_preview
        .as_ref()
        .is_some_and(|p| p.status == "CONFLICT");
    let plug_pending = plug_preview
        .as_ref()
        .map(|p| {
            p.actions
                .iter()
                .filter(|a| {
                    a.action.eq_ignore_ascii_case("CREATE")
                        || a.action.eq_ignore_ascii_case("UPDATE")
                        || a.action.eq_ignore_ascii_case("MERGE")
                })
                .count()
        })
        .unwrap_or(0);

    lines.push(String::new());
    lines.push(style.bold(match lang {
        Lang::Fr => "Et ensuite ?",
        Lang::En => "Next steps:",
    }));

    if !config_on_disk {
        let cmd = init_create_cmd
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("assertledger init {repo_arg}"));
        let label = match lang {
            Lang::Fr => "Ecrire la configuration locale",
            Lang::En => "Write local configuration",
        };
        push_doctor_step(&mut lines, style, label, cmd, false);
    }

    let (plug_label, plug_cmd) = if plug_has_conflict {
        let label = match lang {
            Lang::Fr => "Inspecter les conflits d'integration",
            Lang::En => "Inspect integration conflicts",
        };
        (
            label,
            format!("assertledger plug {repo_arg} --dry-run --brief {lang_flag}"),
        )
    } else if plug_pending > 0 {
        let label = match lang {
            Lang::Fr => "Brancher vos assistants IA",
            Lang::En => "Plug your AI assistants",
        };
        (
            label,
            format!("assertledger start{repo_prefix} --write{gate_flag} {lang_flag}"),
        )
    } else {
        let label = match lang {
            Lang::Fr => "Ouvrir le tableau de bord",
            Lang::En => "Open the project dashboard",
        };
        (
            label,
            format!("assertledger start{repo_prefix} {lang_flag}"),
        )
    };
    push_doctor_step(&mut lines, style, plug_label, plug_cmd, false);

    if config_on_disk {
        let label = match lang {
            Lang::Fr => "Tester votre runner (UNSANDBOXED)",
            Lang::En => "Verify local runner (UNSANDBOXED)",
        };
        push_doctor_step(
            &mut lines,
            style,
            label,
            format!(
                "assertledger doctor {repo_arg} --runtime --allow-unsafe-execution --brief {lang_flag}"
            ),
            false,
        );
    }

    let (ai_label, ai_prompt) = match lang {
        Lang::Fr => (
            "Dans votre assistant IA",
            "\"Prouve mes derniers correctifs avec AssertLedger\"",
        ),
        Lang::En => (
            "In your AI assistant",
            "\"Prove my latest bug fixes with AssertLedger\"",
        ),
    };
    push_doctor_step(&mut lines, style, ai_label, ai_prompt.to_string(), true);

    lines
}

fn append_detected_frameworks(result: &Value, lang: Lang, lines: &mut Vec<String>) {
    if result.get("schemaVersion").and_then(Value::as_str) != Some("3.0.0") {
        return;
    }
    let Some(detected) = result.get("detectedFrameworks").and_then(Value::as_array) else {
        return;
    };
    let prefix = match lang {
        Lang::Fr => "Detecte",
        Lang::En => "Detected",
    };
    for entry in detected {
        let fw = entry.get("framework").and_then(Value::as_str).unwrap_or("");
        let files: Vec<String> = entry
            .get("files")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(quote_repository_entry_str)
                    .collect()
            })
            .unwrap_or_default();
        lines.push(format!("{prefix} {fw}: {}", files.join(", ")));
    }
}

fn append_static_doctor_footer(lang: Lang, style: Style, lines: &mut Vec<String>) {
    lines.push(String::new());
    match lang {
        Lang::Fr => {
            lines.push(
                style
                    .dim(
                        "Limite d'execution : la verification locale reste UNSANDBOXED et exige votre accord explicite.",
                    )
                    .to_string(),
            );
            lines.push(
                style
                    .dim(
                        "Ce diagnostic statique ne prouve pas encore une campagne ni la connexion MCP.",
                    )
                    .to_string(),
            );
        }
        Lang::En => {
            lines.push(
                "Execution limit: verification remains UNSANDBOXED trusted-local and requires explicit operator authorization."
                    .to_string(),
            );
            lines.push(
                "This static diagnostic does not prove campaign evidence or MCP connectivity."
                    .to_string(),
            );
        }
    }
    lines.push(String::new());
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_static_doctor_text(
    root: &Path,
    root_display: &str,
    result: &Value,
    config_diff: &[String],
    init_create_cmd: Option<&str>,
    suggested_update_cmd: Option<&str>,
    lang: Lang,
    stdout: &mut impl Write,
    use_color: bool,
) {
    let style = Style::new(use_color);
    let status = result.get("status").and_then(Value::as_str).unwrap_or("");
    let reason_codes: Vec<String> = result
        .get("reasonCodes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let reasons = if reason_codes.is_empty() {
        match lang {
            Lang::Fr => "aucun".to_string(),
            Lang::En => "none".to_string(),
        }
    } else {
        reason_codes.join(", ")
    };

    let mut lines = match lang {
        Lang::Fr => vec![
            style.verdict_header("AssertLedger doctor", status),
            format!("Statut : {status}"),
            format!("Codes : {reasons}"),
        ],
        Lang::En => vec![
            style.verdict_header("AssertLedger doctor", status),
            format!("Status: {status}"),
            format!("Reason codes: {reasons}"),
        ],
    };

    append_detected_frameworks(result, lang, &mut lines);

    if lang == Lang::En {
        let req_inputs: Vec<&str> = result
            .get("requiredOperatorInputs")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        lines.push(format!(
            "Required operator inputs: {}",
            req_inputs.join(", ")
        ));
        let rendered_diag = render_diagnostics_slice(&reason_codes).unwrap_or_default();
        if !rendered_diag.is_empty() {
            lines.push(rendered_diag);
        }
    } else if !reason_codes.is_empty() {
        let translated: Vec<String> = reason_codes
            .iter()
            .map(|code| brief::translate_reason_code(code, Lang::Fr))
            .collect();
        lines.push(format!("Cause : {}", translated.join(" ; ")));
    }

    if !config_diff.is_empty() {
        lines.push(
            match lang {
                Lang::Fr => "Differences de configuration :",
                Lang::En => "Configuration differences:",
            }
            .to_string(),
        );
        for entry in config_diff {
            lines.push(format!("  - {entry}"));
        }
    }

    let is_ready = matches!(status, "UNCHANGED" | "WOULD_CREATE" | "CREATED")
        && suggested_update_cmd.is_none();

    if let Some(update_cmd) = suggested_update_cmd {
        lines.push(match lang {
            Lang::Fr => format!("Prochaine action sure : {update_cmd}"),
            Lang::En => format!("Next safe action: {update_cmd}"),
        });
    } else if is_ready {
        lines.extend(render_doctor_post_ready_guidance(
            root,
            root_display,
            result,
            init_create_cmd,
            lang,
            style,
        ));
    } else {
        let first_cmd = result
            .get("nextCommands")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first());
        let next_exec = first_cmd
            .and_then(|c| c.get("executable"))
            .and_then(Value::as_str)
            .unwrap_or("assertledger");
        let next_args: Vec<&str> = first_cmd
            .and_then(|c| c.get("arguments"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        lines.push(match lang {
            Lang::Fr => format!(
                "Prochaine action sure : {next_exec} {}",
                next_args.join(" ")
            ),
            Lang::En => format!("Next safe action: {next_exec} {}", next_args.join(" ")),
        });
    }

    append_static_doctor_footer(lang, style, &mut lines);
    let _ = stdout.write_all(lines.join("\n").as_bytes());
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_interactive_config_update_prompt<R: BufRead, W: Write>(
    root_str: &str,
    root_display: &str,
    base_opts: &CliInitOptions,
    test_command_path: Option<&str>,
    conflict_reasons: &[String],
    lang: Lang,
    style: Style,
    reader: &mut R,
    writer: &mut W,
) -> Result<bool, String> {
    let target_file = if conflict_reasons.iter().any(|c| c == "CONFIG_CONFLICT") {
        INIT_CONFIG_FILE
    } else {
        INIT_LOCK_FILE
    };
    let update_cmd = format_init_update_command(root_display, base_opts, test_command_path);

    let (lead, question) = match lang {
        Lang::Fr => (
            format!("Je vois que {target_file} existe deja et n'est plus a jour."),
            "Voulez-vous le mettre a jour maintenant ? [o/N] ",
        ),
        Lang::En => (
            format!("An existing {target_file} is out of date."),
            "Would you like to update it now? [y/N] ",
        ),
    };
    let _ = writeln!(writer);
    let _ = writeln!(writer, "{}", style.bold_yellow(&lead));
    let _ = write!(writer, "{question}");
    let _ = writer.flush();

    let mut answer = String::new();
    let _ = reader.take(256).read_line(&mut answer);
    if !is_affirmative_answer(&answer) {
        let skipped = match lang {
            Lang::Fr => format!(
                "Mise a jour ignoree (aucun fichier modifie). Pour mettre a jour plus tard : {update_cmd}"
            ),
            Lang::En => {
                format!("Update skipped (no files modified). To update later: {update_cmd}")
            }
        };
        let _ = writeln!(writer, "{}", style.dim(&skipped));
        return Ok(false);
    }

    let recovered_opts = recover_operator_init_options(Path::new(root_str));
    let mut update_opts = CliInitOptions {
        dry_run: false,
        update: true,
        ..base_opts.clone()
    };
    if update_opts.adapter_config_path.is_none() {
        update_opts.adapter_config_path = recovered_opts.adapter_config_path;
    }
    if update_opts.test_command.is_none() {
        update_opts.test_command = recovered_opts.test_command;
    }
    let mut unused_diff = Vec::new();
    let (updated_result, _) = initialize_repository_cli(root_str, &update_opts, &mut unused_diff)?;
    let updated_status = updated_result
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("CONFLICT");
    if matches!(updated_status, "CREATED" | "UNCHANGED") {
        let msg = match lang {
            Lang::Fr => format!(
                "{} Configuration mise a jour ({INIT_CONFIG_FILE} + {INIT_LOCK_FILE}).",
                style.bold_green("[OK]")
            ),
            Lang::En => format!(
                "{} Configuration updated ({INIT_CONFIG_FILE} + {INIT_LOCK_FILE}).",
                style.bold_green("[OK]")
            ),
        };
        let _ = writeln!(writer, "{msg}");
        for line in render_doctor_post_ready_guidance(
            Path::new(root_str),
            root_display,
            &updated_result,
            None,
            lang,
            style,
        ) {
            let _ = writeln!(writer, "{line}");
        }
        Ok(true)
    } else {
        let msg = match lang {
            Lang::Fr => format!(
                "{} Impossible de mettre a jour la configuration (statut : {updated_status}).",
                style.bold_red("[NON]")
            ),
            Lang::En => format!(
                "{} Could not update configuration (status: {updated_status}).",
                style.bold_red("[FAIL]")
            ),
        };
        let _ = writeln!(writer, "{msg}");
        Ok(false)
    }
}
