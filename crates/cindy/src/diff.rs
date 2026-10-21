//! Line diffs of two values' `{:#?}` renderings, as data for an event.
//! A type whose `Debug` renders badly in a diff gives a field a better
//! `Debug` (as `builtin::path` does for file content), or overrides
//! [`Diff::diff`] and calls [`text_diff`].

use std::fmt::Debug;

use similar::{ChangeTag, TextDiff as Lines, udiff::UnifiedDiff};

use crate::event::{Hunk, Line, Tag, TextDiff};

const CONTEXT_LINES: usize = 3;

pub trait Diff: Debug {
    fn diff(&self, new: &Self) -> TextDiff {
        text_diff(&format!("{self:#?}"), &format!("{new:#?}"))
    }
}

pub fn text_diff(old: &str, new: &str) -> TextDiff {
    let lines = Lines::from_lines(old, new);
    let mut unified = UnifiedDiff::from_text_diff(&lines);
    unified.context_radius(CONTEXT_LINES);
    let hunks = unified
        .iter_hunks()
        .map(|hunk| Hunk {
            header: hunk.header().to_string(),
            lines: hunk
                .iter_changes()
                .map(|change| Line {
                    tag: match change.tag() {
                        ChangeTag::Equal => Tag::Context,
                        ChangeTag::Delete => Tag::Removed,
                        ChangeTag::Insert => Tag::Added,
                    },
                    text: change
                        .value()
                        .strip_suffix('\n')
                        .unwrap_or(change.value())
                        .to_owned(),
                })
                .collect(),
        })
        .collect();
    TextDiff { hunks }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hunks_carry_tagged_lines_without_newlines() {
        let diff = text_diff("a\nold\nc\n", "a\nnew\nc\n");
        assert_eq!(diff.hunks.len(), 1);
        let lines: Vec<(Tag, &str)> = diff.hunks[0]
            .lines
            .iter()
            .map(|l| (l.tag, l.text.as_str()))
            .collect();
        assert_eq!(
            lines,
            [
                (Tag::Context, "a"),
                (Tag::Removed, "old"),
                (Tag::Added, "new"),
                (Tag::Context, "c"),
            ]
        );
        assert!(text_diff("same\n", "same\n").hunks.is_empty());
    }
}
