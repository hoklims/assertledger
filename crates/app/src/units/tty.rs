//! Clean TTY-aware terminal styling for human-facing CLI output.
//!
//! ANSI escape codes are emitted ONLY when stdout is an interactive terminal,
//! `NO_COLOR` is unset or empty, and `TERM` is not `"dumb"`. Machine-readable
//! `--json` output must never use this module.

use std::io::IsTerminal;

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_RED: &str = "\x1b[31m";
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_YELLOW: &str = "\x1b[33m";
const ANSI_CYAN: &str = "\x1b[36m";
const ANSI_BOLD_RED: &str = "\x1b[1;31m";
const ANSI_BOLD_GREEN: &str = "\x1b[1;32m";
const ANSI_BOLD_YELLOW: &str = "\x1b[1;33m";
const ANSI_BOLD_CYAN: &str = "\x1b[1;36m";

/// Returns `true` when process stdout is attached to an interactive terminal.
pub(crate) fn stdout_is_terminal() -> bool {
    std::io::stdout().is_terminal()
}

/// Pure decision rule for whether ANSI colors may be emitted.
pub(crate) fn color_enabled_for(is_tty: bool, no_color: Option<&str>, term: Option<&str>) -> bool {
    is_tty && no_color.is_none_or(str::is_empty) && term != Some("dumb")
}

/// Returns `true` only when stdout is a TTY, `NO_COLOR` is unset/empty, and `TERM != "dumb"`.
pub(crate) fn color_enabled() -> bool {
    let no_color = std::env::var("NO_COLOR").ok();
    let term = std::env::var("TERM").ok();
    color_enabled_for(stdout_is_terminal(), no_color.as_deref(), term.as_deref())
}

/// Lightweight ANSI formatter that degrades cleanly to plain text when `color == false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Style {
    color: bool,
}

impl Style {
    pub(crate) const fn new(color: bool) -> Self {
        Self { color }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("{code}{text}{ANSI_RESET}")
        } else {
            text.to_string()
        }
    }

    pub(crate) fn bold(&self, text: &str) -> String {
        self.paint(ANSI_BOLD, text)
    }

    pub(crate) fn dim(&self, text: &str) -> String {
        self.paint(ANSI_DIM, text)
    }

    pub(crate) fn green(&self, text: &str) -> String {
        self.paint(ANSI_GREEN, text)
    }

    pub(crate) fn red(&self, text: &str) -> String {
        self.paint(ANSI_RED, text)
    }

    pub(crate) fn yellow(&self, text: &str) -> String {
        self.paint(ANSI_YELLOW, text)
    }

    pub(crate) fn cyan(&self, text: &str) -> String {
        self.paint(ANSI_CYAN, text)
    }

    pub(crate) fn bold_green(&self, text: &str) -> String {
        self.paint(ANSI_BOLD_GREEN, text)
    }

    pub(crate) fn bold_red(&self, text: &str) -> String {
        self.paint(ANSI_BOLD_RED, text)
    }

    pub(crate) fn bold_yellow(&self, text: &str) -> String {
        self.paint(ANSI_BOLD_YELLOW, text)
    }

    pub(crate) fn bold_cyan(&self, text: &str) -> String {
        self.paint(ANSI_BOLD_CYAN, text)
    }

    /// Counts visible characters in `text`, skipping ANSI CSI escape sequences.
    pub(crate) fn visible_len(text: &str) -> usize {
        let mut count = 0usize;
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                let _ = chars.next();
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                count += 1;
            }
        }
        count
    }

    /// Renders a visual progress gauge (e.g. `████████░░`).
    pub(crate) fn progress_bar(
        &self,
        filled_units: usize,
        total_units: usize,
        width: usize,
    ) -> String {
        let width = width.max(4);
        let clamped = filled_units.min(total_units);
        let filled = ((clamped * width) + total_units / 2)
            .checked_div(total_units)
            .unwrap_or(0)
            .min(width);
        let empty = width.saturating_sub(filled);
        let fill_str = "█".repeat(filled);
        let empty_str = "░".repeat(empty);
        let pct = (clamped * 100).checked_div(total_units).unwrap_or(0);
        let colored_fill = if pct >= 80 {
            self.bold_green(&fill_str)
        } else if pct >= 40 {
            self.bold_yellow(&fill_str)
        } else {
            self.bold_cyan(&fill_str)
        };
        format!("{colored_fill}{}", self.dim(&empty_str))
    }

    /// Renders a crisp Unicode box panel with ANSI-aware alignment.
    pub(crate) fn panel_box(
        &self,
        title: &str,
        right_label: &str,
        body_lines: &[String],
        min_width: usize,
    ) -> String {
        let header_content = title.chars().count()
            + right_label.chars().count()
            + if right_label.is_empty() { 6 } else { 9 };
        let body_max = body_lines
            .iter()
            .map(|l| Self::visible_len(l) + 4)
            .max()
            .unwrap_or(0);
        let width = min_width.max(header_content).max(body_max);

        let top = if right_label.is_empty() {
            let dashes = width.saturating_sub(title.chars().count() + 5).max(1);
            format!(
                "{} {} {}",
                self.dim("╭─"),
                self.bold_cyan(title),
                self.dim(&format!("{}╮", "─".repeat(dashes)))
            )
        } else {
            let dashes = width
                .saturating_sub(title.chars().count() + right_label.chars().count() + 8)
                .max(1);
            format!(
                "{} {} {} {} {}",
                self.dim("╭─"),
                self.bold_cyan(title),
                self.dim(&"─".repeat(dashes)),
                self.dim(right_label),
                self.dim("─╮")
            )
        };

        let mut out = Vec::with_capacity(body_lines.len() + 2);
        out.push(top);
        for line in body_lines {
            let vis = Self::visible_len(line);
            let pad = width.saturating_sub(vis + 4);
            out.push(format!(
                "{} {}{} {}",
                self.dim("│"),
                line,
                " ".repeat(pad),
                self.dim("│")
            ));
        }
        out.push(self.dim(&format!("╰{}╯", "─".repeat(width.saturating_sub(2)))));
        out.join("\n")
    }

    pub(crate) fn badge(&self, status: &str) -> String {
        let code = match status {
            "VERIFIED" | "VALID" | "READY" | "CREATED" | "UNCHANGED" | "PASS" | "QUALIFIED" => {
                ANSI_BOLD_GREEN
            }
            "REJECTED" | "INVALID" | "CONFLICT" | "FAIL" | "REFUSED" | "PARTIAL_FAILURE"
            | "ENGINE_ERROR" => ANSI_BOLD_RED,
            "INCONCLUSIVE" | "BLOCKED" | "WOULD_CREATE" | "DRY_RUN" | "WARN" | "SKIPPED" => {
                ANSI_BOLD_YELLOW
            }
            _ => ANSI_BOLD_CYAN,
        };
        self.paint(code, status)
    }

    pub(crate) fn verdict_header(&self, label: &str, status: &str) -> String {
        format!("{}  [{}]", self.bold(label), self.badge(status))
    }

    pub(crate) fn tip(&self, message: &str) -> String {
        format!("{} {message}", self.cyan("Tip:"))
    }

    /// Renders a compact column-aligned table without trailing whitespace.
    pub(crate) fn table(&self, headers: &[&str], rows: &[Vec<String>]) -> String {
        if headers.is_empty() {
            return String::new();
        }
        let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
        for row in rows {
            for (idx, cell) in row.iter().enumerate() {
                if let Some(w) = widths.get_mut(idx) {
                    *w = (*w).max(cell.chars().count());
                }
            }
        }

        let mut lines = Vec::with_capacity(rows.len() + 2);
        let header_line: Vec<String> = headers
            .iter()
            .enumerate()
            .map(|(idx, h)| {
                let col_width = widths.get(idx).copied().unwrap_or(0);
                let pad = col_width.saturating_sub(h.chars().count());
                if idx + 1 == headers.len() {
                    (*h).to_string()
                } else {
                    format!("{h}{}", " ".repeat(pad))
                }
            })
            .collect();
        lines.push(self.dim(&format!("  {}", header_line.join("  "))));

        let sep_line: Vec<String> = widths.iter().map(|&w| "-".repeat(w.max(1))).collect();
        lines.push(self.dim(&format!("  {}", sep_line.join("  "))));

        for row in rows {
            let cells: Vec<String> = (0..headers.len())
                .map(|idx| {
                    let raw = row.get(idx).map(String::as_str).unwrap_or("");
                    let col_width = widths.get(idx).copied().unwrap_or(0);
                    let pad = col_width.saturating_sub(raw.chars().count());
                    let styled = match raw {
                        "PASS" | "VERIFIED" | "VALID" | "READY" | "SELECTED" => self.green(raw),
                        "FAIL" | "REJECTED" | "INVALID" | "CONFLICT" => self.red(raw),
                        "WARN" | "BLOCKED" | "INCONCLUSIVE" | "DRY_RUN" => self.yellow(raw),
                        _ => raw.to_string(),
                    };
                    if idx + 1 == headers.len() {
                        styled
                    } else {
                        format!("{styled}{}", " ".repeat(pad))
                    }
                })
                .collect();
            lines.push(format!("  {}", cells.join("  ")));
        }

        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_enabled_respects_tty_no_color_and_dumb_term() {
        assert!(color_enabled_for(true, None, Some("xterm-256color")));
        assert!(color_enabled_for(true, Some(""), Some("xterm")));
        assert!(!color_enabled_for(false, None, Some("xterm-256color")));
        assert!(!color_enabled_for(true, Some("1"), Some("xterm-256color")));
        assert!(!color_enabled_for(true, Some("true"), None));
        assert!(!color_enabled_for(true, None, Some("dumb")));
    }

    #[test]
    fn plain_style_never_emits_ansi_escapes() {
        let style = Style::new(false);
        let rendered = format!(
            "{}\n{}\n{}",
            style.verdict_header("AssertLedger verify", "VERIFIED"),
            style.table(
                &["Rail", "Status"],
                &[
                    vec!["Schema".to_string(), "PASS".to_string()],
                    vec!["Artifact digest".to_string(), "FAIL".to_string()],
                ],
            ),
            style.tip("run 'assertledger view manifest.json --open'"),
        );
        assert!(!rendered.contains('\x1b'));
        assert!(rendered.contains("AssertLedger verify  [VERIFIED]"));
        assert!(rendered.contains("Schema"));
        assert!(rendered.contains("Tip: run 'assertledger view manifest.json --open'"));
    }

    #[test]
    fn colored_style_wraps_tokens_with_reset() {
        let style = Style::new(true);
        let header = style.verdict_header("AssertLedger replay", "VALID");
        assert!(header.contains("\x1b[1;32mVALID\x1b[0m"));
        let bad = style.badge("REJECTED");
        assert!(bad.contains("\x1b[1;31mREJECTED\x1b[0m"));
    }
}
