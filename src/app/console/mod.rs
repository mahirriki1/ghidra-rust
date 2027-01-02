//! Session-only console. Program data is never interpreted as code.
use super::*;
use egui::{Color32, Key};

mod debug;
mod native;
mod python;
#[cfg(test)]
mod tests;
mod ui;

const SCROLLBACK: usize = 1000;
const HISTORY: usize = 100;
const ROW_LIMIT: usize = 256;
const INPUT_LIMIT: usize = 2048;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
enum Mode {
    #[default]
    Native,
    Python,
    Debug,
    Output,
}

#[derive(Clone, Copy, Debug)]
enum Link {
    Mapped(u64),
    Site {
        owner: u64,
        address: u64,
        revision: (u64, u64),
    },
    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    Runtime {
        epoch: u64,
        revision: u64,
        address: u64,
    },
}

struct Span {
    text: String,
    color: Color32,
    link: Option<Link>,
}

#[derive(Default)]
struct Line {
    spans: Vec<Span>,
    reuse: Option<String>,
    search: String,
}

impl Line {
    fn text(mut self, text: &str, color: Color32) -> Self {
        let text = crop(&theme::display_label(&crop(text, INPUT_LIMIT)), INPUT_LIMIT);
        self.search.push_str(&text.to_lowercase());
        self.search.push(' ');
        self.spans.push(Span {
            text,
            color,
            link: None,
        });
        self
    }
    fn address(mut self, address: u64, link: Link) -> Self {
        self = self.text(&format!("{address:08X}"), theme::BLUE);
        self.spans.last_mut().unwrap().link = Some(link);
        self
    }
    fn command(command: &str, mode: Mode) -> Self {
        let mut line = Self::default().text(
            if mode == Mode::Python { ">>>" } else { "›" },
            theme::ACCENT,
        );
        line.reuse = Some(command.into());
        line.text(command, theme::TEXT)
    }
    fn note(text: &str) -> Self {
        Self::default().text(text, theme::MUTED)
    }
}

#[derive(Default)]
struct Buffer {
    lines: VecDeque<Line>,
    visible: Vec<usize>,
    dirty: bool,
    query: Option<String>,
    history: VecDeque<String>,
    draft: String,
    cursor: Option<usize>,
    saved: String,
}

impl Buffer {
    fn append(&mut self, line: Line) {
        if self.lines.len() == SCROLLBACK {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
        self.dirty = true;
    }
    fn clear(&mut self) {
        self.lines.clear();
        self.visible.clear();
        self.query = None;
    }
    fn filter(&mut self) {
        if !self.dirty {
            return;
        }
        let needle = self.query.as_deref().unwrap_or("").to_lowercase();
        self.visible = self
            .lines
            .iter()
            .enumerate()
            .filter_map(|(i, line)| line.search.contains(&needle).then_some(i))
            .collect();
        self.dirty = false;
    }
    fn remember(&mut self, input: &str) {
        self.cursor = None;
        self.saved.clear();
        self.draft.clear();
        if self.history.front().is_none_or(|s| s != input) {
            self.history.push_front(input.to_owned());
            self.history.truncate(HISTORY);
        }
    }
    fn recall(&mut self, older: bool) {
        if self.history.is_empty() {
            return;
        }
        self.cursor = if older {
            if self.cursor.is_none() {
                self.saved.clone_from(&self.draft);
            }
            Some(
                self.cursor
                    .map_or(0, |n| (n + 1).min(self.history.len() - 1)),
            )
        } else {
            let Some(n) = self.cursor else {
                return;
            };
            n.checked_sub(1)
        };
        self.draft
            .clone_from(self.cursor.map_or(&self.saved, |n| &self.history[n]));
    }
}

#[derive(Default)]
pub(super) struct Console {
    pub(super) open: bool,
    maximized: bool,
    mode: Mode,
    language: Mode,
    buffers: [Buffer; 4],
    focus: bool,
    choices: Option<ui::Choices>,
    scan: Option<native::Scan>,
    program: Option<(u64, u64)>,
    python: python::Runtime,
}

impl Console {
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(super) fn fixture_result(&self, entry: u64) -> bool {
        self.buffers[Mode::Native as usize]
            .lines
            .back()
            .is_some_and(|line| {
                line.search.contains("branch_loop")
                    && matches!(line.spans[0].link, Some(Link::Mapped(pc)) if pc==entry)
            })
    }

    fn buffer(&mut self) -> &mut Buffer {
        &mut self.buffers[self.mode as usize]
    }
    fn select(&mut self, mode: Mode) {
        if matches!(mode, Mode::Python | Mode::Native) {
            self.language = mode;
        }
        self.mode = mode;
        self.choices = None;
        self.focus = true;
    }
    pub(super) fn toggle(&mut self) {
        self.open = !self.open;
        self.maximized = false;
        self.choices = None;
        self.focus = self.open;
    }
    pub(super) fn reviewing(&self) -> bool {
        self.python.review.is_some()
    }
    pub(super) fn shutdown(&mut self) {
        self.python.shutdown();
    }
    pub(super) fn program_changed(&mut self) {
        self.python.stop();
        self.python.review = None;
        self.buffers = Default::default();
        self.select(Mode::Native);
        self.focus = false;
        self.scan = None;
        self.program = None;
    }
    fn error(&mut self, text: &str) {
        self.buffer()
            .append(Line::default().text(text, theme::ERROR));
    }
    pub(super) fn output<'a>(
        &mut self,
        title: &str,
        note: &str,
        rows: impl Iterator<Item = (Option<u64>, &'a str, &'a str)>,
    ) {
        let log = &mut self.buffers[Mode::Output as usize];
        log.append(
            Line::default()
                .text(title, theme::DATA_POINTER)
                .text(note, theme::MUTED),
        );
        for (i, (pc, name, detail)) in rows.take(ROW_LIMIT + 1).enumerate() {
            if i == ROW_LIMIT {
                log.append(Line::note("More results in Extensions"));
                break;
            }
            let mut line = Line::default();
            if let Some(pc) = pc {
                line = line.address(pc, Link::Mapped(pc));
            }
            log.append(line.text(name, theme::TEXT).text(detail, theme::MUTED));
        }
    }
}

impl DesktopApp {
    pub(super) fn console_activity(&mut self) {
        let log = &mut self.console.buffers[Mode::Output as usize];
        for (event, error) in self.extensions.events.drain(..) {
            log.append(Line::default().text(
                &event,
                if error {
                    theme::ERROR
                } else {
                    theme::DATA_POINTER
                },
            ));
        }
    }

    fn console_go(&mut self, link: Link, ctx: &egui::Context) -> Result<(), String> {
        if self.navigation_commands_blocked() {
            return Err("Finish the current operation first".into());
        }
        match link {
            Link::Mapped(pc) => self.go_to(&format!("0x{pc:x}"), ctx)?,
            Link::Site {
                owner,
                address,
                revision,
            } => {
                if revision != (self.revision, self.reference_revision) {
                    return Err("References changed. Repeat the query.".into());
                }
                self.navigate_reference(owner, address, ctx);
            }
            #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
            Link::Runtime {
                epoch,
                revision,
                address,
            } => {
                if epoch != self.live_debugger.session_epoch
                    || self.live_debugger.history.open
                    || !self
                        .live_debugger
                        .snapshot()
                        .is_some_and(|s| !s.pending && s.revision == revision)
                {
                    return Err("That live stop is no longer selected".into());
                }
                self.live_debugger.manual = true;
                self.browse_live_address(address, revision);
            }
        }
        self.console.maximized = false;
        Ok(())
    }

    fn submit_console(&mut self, ctx: &egui::Context) {
        let mode = self.console.mode;
        if mode == Mode::Output || self.navigation_commands_blocked() {
            return;
        }
        let buffer = self.console.buffer();
        let input = buffer.draft.trim().to_string();
        if input.is_empty() {
            return;
        }
        buffer.remember(&input);
        if mode == Mode::Native {
            self.console.scan = None;
        }
        self.console.choices = None;
        self.console.focus = true;
        if input == "clear" {
            self.console.buffer().clear();
            return;
        }
        self.console.buffer().append(Line::command(&input, mode));
        let result = match (mode, input.as_str()) {
            (_, "help" | "?") => Ok(mode
                .commands()
                .iter()
                .map(|(cmd, desc)| {
                    let mut line = Line::default()
                        .text(cmd, theme::BLUE)
                        .text(desc, theme::MUTED);
                    line.reuse = Some(cmd.to_string());
                    line
                })
                .collect()),
            (Mode::Native, _) => self.native_command(&input, ctx),
            (Mode::Debug, _) => self.debug_command(&input),
            (Mode::Python, _) => self.python_command(input).map(|_| vec![]),
            _ => unreachable!(),
        };
        match result {
            Ok(lines) => {
                for line in lines {
                    self.console.buffer().append(line);
                }
            }
            Err(e) => self.console.error(&e),
        }
    }
}
