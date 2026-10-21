//! What a run did, as data. Builtins and plays emit events; the CLI
//! renders them for people, `--headless` writes them out for machines,
//! and tests assert on them.
//!
//! A worker sends its events to the orchestrator over the RPC channel;
//! the orchestrator passes them, with its own, to whoever named a socket
//! in `CINDY_EVENTS_SOCKET`. With nobody listening they are dropped.

use std::cell::RefCell;
use std::io::Write as _;
use std::sync::{Mutex, OnceLock};

use crate::builtin::Return;

#[derive(Clone, PartialEq, Eq)]
#[crate::wire]
pub struct Event {
    /// The remote call it happened in, if any.
    pub call: Option<Call>,
    pub kind: Kind,
}

#[derive(Clone, PartialEq, Eq)]
#[crate::wire]
pub struct Call {
    /// The remote fn's wire id (`module::path::name`).
    pub function: String,
    /// Where the playbook called it.
    pub site: Option<Site>,
}

#[derive(Clone, PartialEq, Eq)]
#[crate::wire]
pub struct Site {
    pub file: String,
    pub line: u32,
    pub column: u32,
}

impl Site {
    /// The caller's location, through any chain of `#[track_caller]` fns.
    #[doc(hidden)]
    #[track_caller]
    pub fn caller() -> Self {
        let at = std::panic::Location::caller();
        Site {
            file: at.file().to_owned(),
            line: at.line(),
            column: at.column(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
#[crate::wire]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Something on the target changed — or, under `--check`
    /// (`applied: false`), would have.
    Changed {
        subject: String,
        applied: bool,
        detail: Option<String>,
        diff: Option<TextDiff>,
    },
    /// `--check` ran a program on the author's word that it only reads.
    Probe {
        program: String,
    },
    /// `--check` didn't run a program.
    Skipped {
        program: String,
    },
    /// A region `--check` couldn't examine, and why.
    Unexamined {
        reason: String,
    },
    Warning {
        message: String,
    },
}

/// A line diff, structured so each renderer styles it its own way.
#[derive(Clone, PartialEq, Eq)]
#[crate::wire]
pub struct TextDiff {
    pub hunks: Vec<Hunk>,
}

/// As a plain unified diff.
impl std::fmt::Display for TextDiff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for hunk in &self.hunks {
            writeln!(f, "{}", hunk.header)?;
            for line in &hunk.lines {
                let sign = match line.tag {
                    Tag::Context => ' ',
                    Tag::Removed => '-',
                    Tag::Added => '+',
                };
                writeln!(f, "{sign}{}", line.text)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
#[crate::wire]
pub struct Hunk {
    /// `@@ -a,b +c,d @@`
    pub header: String,
    pub lines: Vec<Line>,
}

#[derive(Clone, PartialEq, Eq)]
#[crate::wire]
pub struct Line {
    pub tag: Tag,
    /// Without its trailing newline.
    pub text: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[crate::wire]
#[serde(rename_all = "snake_case")]
pub enum Tag {
    Context,
    Removed,
    Added,
}

/// Report a change; the returned [`Return::Changed`] is what the
/// builtin or remote fn returns, so "reported" and "returned" can't
/// disagree.
///
/// ```ignore
/// return Ok(cindy::event::changed("/etc/motd").diff(&old, &new).report());
/// ```
#[must_use = "nothing is reported until `.report()`"]
pub fn changed(subject: impl Into<String>) -> Change {
    Change {
        subject: subject.into(),
        detail: None,
        diff: None,
    }
}

pub struct Change {
    subject: String,
    detail: Option<String>,
    diff: Option<TextDiff>,
}

impl Change {
    /// What happened to the subject, when it isn't obvious from it.
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn diff<T: crate::Diff>(mut self, old: &T, new: &T) -> Self {
        self.diff = Some(old.diff(new));
        self
    }

    pub fn report(self) -> Return {
        emit(Kind::Changed {
            subject: self.subject,
            applied: !crate::dry_run(),
            detail: self.detail,
            diff: self.diff,
        });
        Return::Changed
    }
}

/// Mark a region `--check` can't examine — work skipped because it
/// depends on something check mode didn't do — so the run doesn't read
/// as fully covered.
pub fn unexamined(reason: impl Into<String>) {
    emit(Kind::Unexamined {
        reason: reason.into(),
    });
}

pub fn warning(message: impl Into<String>) {
    emit(Kind::Warning {
        message: message.into(),
    });
}

pub(crate) fn probe(program: impl Into<String>) {
    emit(Kind::Probe {
        program: program.into(),
    });
}

pub(crate) fn skipped(program: impl Into<String>) {
    emit(Kind::Skipped {
        program: program.into(),
    });
}

#[cfg_attr(not(feature = "orchestrator"), allow(dead_code))]
enum Sink {
    /// A worker: events become frames on the RPC channel.
    Worker(tokio::sync::mpsc::UnboundedSender<Vec<u8>>),
    /// An orchestrator: JSON lines to the socket the CLI named.
    Socket(Mutex<std::os::unix::net::UnixStream>),
}

static SINK: OnceLock<Sink> = OnceLock::new();

pub(crate) fn install_worker_sink(frames: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) {
    let _ = SINK.set(Sink::Worker(frames));
}

/// Connects to `CINDY_EVENTS_SOCKET` if it is set.
#[doc(hidden)]
pub fn connect_orchestrator_sink() -> crate::Result<()> {
    use crate::Context as _;
    let Some(path) = std::env::var_os("CINDY_EVENTS_SOCKET") else {
        return Ok(());
    };
    let socket = std::os::unix::net::UnixStream::connect(&path)
        .context(format!("Couldn't connect to the events socket {path:?}"))?;
    let _ = SINK.set(Sink::Socket(Mutex::new(socket)));
    Ok(())
}

pub fn emit(kind: Kind) {
    forward(Event {
        call: current_call(),
        kind,
    });
}

/// Onwards from here: an event that arrived from a worker, or one
/// emitted in this process.
pub(crate) fn forward(event: Event) {
    match SINK.get() {
        None => {}
        Some(Sink::Worker(frames)) => {
            let frame = postcard::to_allocvec_cobs(&crate::common::WorkerOutbound::Event(event))
                .expect("Failed to serialize an event");
            let _ = frames.send(frame);
        }
        Some(Sink::Socket(socket)) => {
            let mut line = crate::__reexports::serde_json::to_vec(&event)
                .expect("Failed to serialize an event");
            line.push(b'\n');
            // A listener that went away mustn't fail the play.
            let mut socket = socket.lock().unwrap_or_else(|p| p.into_inner());
            let _ = socket.write_all(&line);
        }
    }
}

tokio::task_local! {
    static CALL: Option<Call>;
}

thread_local! {
    /// The same, for a sync body running in `spawn_blocking`, where the
    /// task-local isn't visible.
    static BLOCKING_CALL: RefCell<Option<Call>> = const { RefCell::new(None) };
}

fn current_call() -> Option<Call> {
    CALL.try_with(Clone::clone)
        .ok()
        .flatten()
        .or_else(|| BLOCKING_CALL.with(|c| c.borrow().clone()))
}

pub(crate) async fn in_call<F: std::future::Future>(call: Call, f: F) -> F::Output {
    CALL.scope(Some(call), f).await
}

/// Carry the current call into a `spawn_blocking` closure: capture with
/// [`current`], re-enter with [`blocking`].
#[doc(hidden)]
pub fn current() -> Option<Call> {
    current_call()
}

#[doc(hidden)]
pub fn blocking<R>(call: Option<Call>, f: impl FnOnce() -> R) -> R {
    let previous = BLOCKING_CALL.with(|c| c.replace(call));
    let result = f();
    BLOCKING_CALL.with(|c| *c.borrow_mut() = previous);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_round_trip_postcard_and_json() {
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
                applied: true,
                detail: None,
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
        let wire = postcard::to_allocvec(&event).unwrap();
        assert_eq!(postcard::from_bytes::<Event>(&wire).unwrap(), event);
        let json = serde_json::to_string(&event).unwrap();
        assert!(
            json.contains(r#""changed":{"subject":"/etc/motd""#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), event);
    }

    #[test]
    fn a_blocking_scope_sets_and_restores_the_call() {
        let call = Call {
            function: "f".into(),
            site: None,
        };
        assert_eq!(current(), None);
        blocking(Some(call.clone()), || assert_eq!(current(), Some(call)));
        assert_eq!(current(), None);
    }

    #[test]
    fn site_caller_is_the_caller() {
        let line = line!() + 1;
        let site = Site::caller();
        assert_eq!((site.file.as_str(), site.line), (file!(), line));
    }
}
