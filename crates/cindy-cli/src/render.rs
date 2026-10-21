//! Events as the lines a person reads. Styled with ANSI; the plain
//! output strips it, the TUI parses it.

use cindy::event::{Event, Kind, Tag, TextDiff};

const HEADER: &str = "\x1b[36;1m";
const REMOVED: &str = "\x1b[31m";
const ADDED: &str = "\x1b[32m";
const NOTICE: &str = "\x1b[33m";
const DIM: &str = "\x1b[2m";
const RESET: &str = "\x1b[0m";

pub fn lines(event: &Event) -> Vec<String> {
    let site = event
        .call
        .as_ref()
        .and_then(|c| c.site.as_ref())
        .map_or(String::new(), |s| {
            format!(" {DIM}{}:{}{RESET}", s.file, s.line)
        });
    let mut out = Vec::new();
    match &event.kind {
        Kind::Changed {
            subject,
            applied,
            detail,
            diff,
        } => {
            let would = if *applied { "" } else { " (would change)" };
            let mut detail = detail.iter().flat_map(|d| d.lines());
            let first = detail.next().map_or(String::new(), |d| format!(" {d}"));
            out.push(format!("{HEADER}~ {subject}{first}{would}{RESET}{site}"));
            out.extend(detail.map(|d| format!("  {d}")));
            if let Some(diff) = diff {
                out.extend(diff_lines(diff));
            }
        }
        Kind::Probe { program } => out.push(format!(
            "{HEADER}? probe {program} (asserted read-only){RESET}{site}"
        )),
        Kind::Skipped { program } => out.push(format!(
            "{DIM}[dry-run] {program} not executed{RESET}{site}"
        )),
        Kind::Unexamined { reason } => {
            out.push(format!("{NOTICE}? unexamined: {reason}{RESET}{site}"))
        }
        Kind::Warning { message } => out.push(format!("{NOTICE}! {message}{RESET}{site}")),
    }
    out
}

fn diff_lines(diff: &TextDiff) -> impl Iterator<Item = String> + '_ {
    diff.hunks.iter().flat_map(|hunk| {
        std::iter::once(format!("{HEADER}{}{RESET}", hunk.header)).chain(hunk.lines.iter().map(
            |line| match line.tag {
                Tag::Context => format!(" {}", line.text),
                Tag::Removed => format!("{REMOVED}-{}{RESET}", line.text),
                Tag::Added => format!("{ADDED}+{}{RESET}", line.text),
            },
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cindy::event::{Call, Hunk, Line, Site};

    fn plain(lines: Vec<String>) -> Vec<String> {
        lines
            .into_iter()
            .map(|l| {
                let mut out = String::new();
                let mut chars = l.chars();
                while let Some(c) = chars.next() {
                    if c == '\x1b' {
                        chars.by_ref().find(|&c| c == 'm');
                    } else {
                        out.push(c);
                    }
                }
                out
            })
            .collect()
    }

    #[test]
    fn a_change_renders_its_subject_detail_site_and_diff() {
        let event = Event {
            call: Some(Call {
                function: "cindy::builtin::path::file_raw".into(),
                site: Some(Site {
                    file: "src/main.rs".into(),
                    line: 12,
                    column: 5,
                }),
            }),
            kind: Kind::Changed {
                subject: "/etc/motd".into(),
                applied: false,
                detail: Some("first\nsecond".into()),
                diff: Some(TextDiff {
                    hunks: vec![Hunk {
                        header: "@@ -1 +1 @@".into(),
                        lines: vec![
                            Line {
                                tag: Tag::Removed,
                                text: "old".into(),
                            },
                            Line {
                                tag: Tag::Added,
                                text: "new".into(),
                            },
                        ],
                    }],
                }),
            },
        };
        assert_eq!(
            plain(lines(&event)),
            [
                "~ /etc/motd first (would change) src/main.rs:12",
                "  second",
                "@@ -1 +1 @@",
                "-old",
                "+new",
            ]
        );
    }
}
