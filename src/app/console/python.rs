use super::*;
use extensions::{Binding, runner};
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
#[path = "process.rs"]
mod process;
use process::{Input, Message, Process};

#[derive(Default)]
pub(super) struct Runtime {
    pub review: Option<Review>,
    process: Option<Process>,
    binding: Option<Binding>,
    pub busy: bool,
    preview: Vec<Option<Line>>,
}

#[derive(Default)]
pub(super) struct Review {
    path: String,
    pending: Option<JoinHandle<Result<runner::Executable, String>>>,
    exe: Option<runner::Executable>,
    error: Option<String>,
}

impl Runtime {
    pub fn running(&self) -> bool {
        self.binding.is_some()
    }
    pub fn stop(&mut self) {
        self.preview.clear();
        self.binding = None;
        self.busy = false;
        if let Some(p) = &self.process {
            p.canceled.store(true, Ordering::Release);
        }
    }
    pub fn shutdown(&mut self) {
        self.stop();
        if let Some(p) = self.process.take() {
            let _ = p.task.join();
        }
    }
    pub fn review(&mut self) {
        if self.process.is_none() {
            self.review = Some(Review::default());
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl DesktopApp {
    pub(in crate::app) fn python_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut review) = self.console.python.review.take() else {
            return;
        };
        if self.navigation_commands_blocked() {
            return;
        }
        if let Some(task) = &review.pending {
            if task.is_finished() {
                match review
                    .pending
                    .take()
                    .unwrap()
                    .join()
                    .unwrap_or_else(|_| Err("Interpreter check stopped".into()))
                {
                    Ok(exe) => review.exe = Some(exe),
                    Err(error) => review.error = Some(error),
                }
            } else {
                ctx.request_repaint_after(Duration::from_millis(50));
            }
        }
        let mut cancel = false;
        let mut start = false;
        let modal = egui::Modal::new(egui::Id::unique("console-python-trust")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.).clamp(180., 480.));
            ui.heading("Start a local Python session?");
            ScrollArea::vertical()
                .max_height((ctx.content_rect().height() - 140.).max(100.))
                .show(ui, |ui| {
                    ui.colored_label(theme::WARNING, concat!(
                        "This runs real code with your account’s permissions. The interpreter and ",
                        "anything you enter can read, change or delete files and use the network. ",
                        "There is no sandbox."
                    ));
                    ui.label(concat!(
                        "Trust only an interpreter you installed. Never paste untrusted code. ",
                        "Helpers can read names, strings and references, including saved analysis. ",
                        "This approval applies to one session only."
                    ));
                    ui.label(concat!(
                        "Changing the program, selection or analysis stops the session. ",
                        "Hiding the console keeps it running."
                    ));
                    ui.separator();
                    if let Some(exe) = &review.exe {
                        ui.label("Interpreter");
                        ui.monospace(exe.path.display().to_string());
                        ui.label("SHA-256");
                        ui.monospace(&exe.hash);
                    } else {
                        ui.label("Absolute path to a trusted Python 3 interpreter");
                        ui.add_enabled(
                            review.pending.is_none(),
                            TextEdit::singleline(&mut review.path)
                                .char_limit(2048)
                                .desired_width(f32::INFINITY),
                        );
                    }
                    if let Some(error) = &review.error {
                        ui.colored_label(theme::ERROR, theme::display_label(error));
                    }
                });
            ui.horizontal_wrapped(|ui| {
                cancel = ui.button("Cancel").clicked();
                if review.exe.is_some() {
                    start = ui.button("Trust and start Python").clicked();
                } else if review.pending.is_some() {
                    ui.spinner();
                } else if ui.button("Check interpreter").clicked() {
                    let path = PathBuf::from(review.path.trim());
                    if !path.is_absolute() {
                        review.error = Some("Enter an absolute local path".into());
                    } else {
                        review.error = None;
                        let guards = self.extension_guards();
                        match std::thread::Builder::new().spawn(move || {
                            runner::Executable::inspect(path, &guards.resolve()?)
                        }) {
                            Ok(task) => review.pending = Some(task),
                            Err(e) => review.error = Some(e.to_string()),
                        }
                        ctx.request_repaint();
                    }
                }
            });
        });
        if cancel || modal.should_close() {
            return;
        }
        if start {
            let Some(binding) = Binding::capture(self) else {
                self.console.error("Open a program first");
                return;
            };
            match Process::launch(
                review.exe.take().unwrap(),
                self.extension_guards(),
                ctx.clone(),
            ) {
                Ok(p) => {
                    self.console.python.process = Some(p);
                    self.console.python.binding = Some(binding);
                    self.console.python.busy = true;
                    self.console.select(Mode::Python);
                    self.console
                        .buffer()
                        .append(Line::note("Starting trusted local Python…"));
                    ctx.request_repaint();
                    return;
                }
                Err(e) => review.error = Some(e),
            }
        }
        self.console.python.review = Some(review);
    }

    pub(super) fn python_command(&mut self, code: String) -> Result<(), String> {
        let py = &self.console.python;
        if !py.binding.as_ref().is_some_and(|b| b.current(self)) {
            return Err("Start a new trusted Python session".into());
        }
        if py.busy {
            return Err("Python is busy".into());
        }
        py.process
            .as_ref()
            .ok_or("Python session stopped")?
            .send
            .try_send(Input::Code(code))
            .map_err(|_| "Python session unavailable")?;
        self.console.python.busy = true;
        Ok(())
    }

    fn python_rows(&mut self, request: Message) -> Result<serde_json::Value, String> {
        use serde_json::json;
        self.console.python.preview.clear();
        Ok(match request {
            Message::Function { .. } => {
                let pc = self.console_function()?;
                let name = self
                    .reference_name(pc)
                    .unwrap_or("Unnamed function")
                    .to_owned();
                self.console.python.preview.push(Some(
                    Line::default()
                        .address(pc, Link::Mapped(pc))
                        .text(&name, theme::SYNTAX_TYPE),
                ));
                json!({"rows":[{"address":pc,"name":name,"saved":self.cached_functions}],"saved":self.cached_functions})
            }
            Message::Strings { .. } => {
                let mut rows = Vec::new();
                for s in self.strings.iter().take(ROW_LIMIT) {
                    let text = crop(&s.text, 256);
                    let line = Line::default()
                        .address(s.address, Link::Mapped(s.address))
                        .text(&text, theme::EDGE_TRUE);
                    self.console.python.preview.push(Some(line));
                    rows.push(json!({"address":s.address,"text":text,"saved":self.cached_strings}));
                }
                json!({"rows":rows,"limited":self.strings.len()>ROW_LIMIT,"saved":self.cached_strings})
            }
            Message::References { target } => {
                let mut rows = self.console_refs(self.resolve_location(&target)?)?;
                let limited = rows.len() > ROW_LIMIT;
                rows.truncate(ROW_LIMIT);
                self.console.python.preview = rows
                    .iter()
                    .map(|r| Some(self.console_reference(r)))
                    .collect();
                json!({"rows":rows,"limited":limited,"saved":self.saved_references})
            }
            _ => unreachable!(),
        })
    }

    pub(super) fn poll_python(&mut self, ctx: &egui::Context) {
        if self
            .console
            .python
            .binding
            .as_ref()
            .is_some_and(|b| !b.current(self))
        {
            self.console.python.stop();
            self.console.buffers[Mode::Python as usize].append(Line::note(
                "Session stopped · program, selection or analysis changed",
            ));
        }
        let Some(process) = &self.console.python.process else {
            return;
        };
        if process.task.is_finished() {
            let p = self.console.python.process.take().unwrap();
            let result = p
                .task
                .join()
                .unwrap_or_else(|_| Err("Python supervisor stopped".into()));
            if self.console.python.running()
                && let Err(e) = result
            {
                self.console.buffers[Mode::Python as usize]
                    .append(Line::default().text(&e, theme::ERROR));
            }
            self.console.python.stop();
            return;
        }
        ctx.request_repaint_after(if self.console.python.busy {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(500)
        });
        if !self.console.python.running() {
            return;
        }
        let Ok(message) = process.incoming.try_recv() else {
            return;
        };
        match message {
            Message::Ready => {
                self.console.python.busy = false;
                self.console.buffers[Mode::Python as usize].append(Line::note(
                    "Python ready · help() for read-only previews · references may be partial",
                ));
            }
            Message::Done { text, failed, show } => {
                self.console.python.busy = false;
                let log = &mut self.console.buffers[Mode::Python as usize];
                for line in text.lines().take(ROW_LIMIT) {
                    log.append(
                        Line::default().text(line, if failed { theme::ERROR } else { theme::TEXT }),
                    );
                }
                if text.lines().count() > ROW_LIMIT {
                    log.append(Line::note("Further output omitted"));
                }
                let mut preview = std::mem::take(&mut self.console.python.preview);
                if !failed {
                    for index in show {
                        if let Some(line) = preview.get_mut(index).and_then(Option::take) {
                            log.append(line);
                        }
                    }
                }
            }
            request => {
                let send = process.send.clone();
                let response = self
                    .python_rows(request)
                    .unwrap_or_else(|e| serde_json::json!({"error":e}));
                if send.try_send(Input::Rows(response)).is_err() {
                    self.console.python.stop();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::keyboard_app;

    fn pump(app: &mut DesktopApp, ctx: &egui::Context) {
        let until = Instant::now() + Duration::from_secs(15);
        while app.console.python.busy {
            app.poll_python(ctx);
            assert!(Instant::now() < until, "Python did not return");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn launch(app: &mut DesktopApp, ctx: &egui::Context) {
        let path = PathBuf::from(std::env::var_os("P61_TEST_PYTHON").unwrap());
        let exe = runner::Executable::inspect(path, &Default::default()).unwrap();
        let process = Process::launch(exe, Default::default(), ctx.clone()).unwrap();
        app.console.select(Mode::Python);
        app.console.python.binding = Binding::capture(app);
        app.console.python.process = Some(process);
        app.console.python.busy = true;
        pump(app, ctx);
        assert!(
            app.console.python.running(),
            "{}",
            app.console.buffer().lines.back().unwrap().search
        );
    }

    #[test]
    #[ignore = "requires an explicitly selected P61_TEST_PYTHON interpreter"]
    fn real_python_helpers_persist_and_stale_results_never_land() {
        let ctx = egui::Context::default();
        let mut app = keyboard_app();
        app.strings = vec![StringEntry {
            address: 0x1080,
            text: "Ready".into(),
            encoding: "ASCII".into(),
            length: None,
        }];
        app.call_index = Some(Arc::new(crate::call_analysis::CallIndex::new(
            CallAnalysis {
                references: vec![CallReference {
                    caller: 0x1000,
                    address: 0x1004,
                    target: 0x1040,
                }],
                ..Default::default()
            },
        )));
        launch(&mut app, &ctx);
        for (code, expected) in [
            ("x = current_function()['name']", "python ready"),
            ("x + strings().filter('ready')[0]['text']", "entryready"),
            ("hex(references_to('next')[0]['address'])", "0x1004"),
            ("1 / 0", "zerodivisionerror"),
            ("print('a' * 100000)", "output truncated"),
        ] {
            app.python_command(code.into()).unwrap();
            pump(&mut app, &ctx);
            let text = &app.console.buffer().lines.back().unwrap().search;
            assert!(text.contains(expected), "{text}");
        }
        app.python_command("strings().filter('Rea')".into())
            .unwrap();
        pump(&mut app, &ctx);
        assert!(matches!(
            app.console.buffer().lines.back().unwrap().spans[0].link,
            Some(Link::Mapped(0x1080))
        ));
        app.python_command("import time; time.sleep(30); print('late reply')".into())
            .unwrap();
        app.revision += 1;
        app.poll_python(&ctx);
        assert!(!app.console.python.running());
        let start = Instant::now();
        app.console.shutdown();
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(
            app.console
                .buffer()
                .lines
                .iter()
                .all(|line| !line.search.contains("late reply"))
        );
    }

    #[test]
    #[ignore = "requires an explicitly selected P61_TEST_PYTHON interpreter"]
    fn real_python_deadline_stops_a_blocked_command() {
        let ctx = egui::Context::default();
        let mut app = keyboard_app();
        launch(&mut app, &ctx);
        app.python_command("import time; time.sleep(30)".into())
            .unwrap();
        pump(&mut app, &ctx);
        assert!(!app.console.python.running());
        assert!(
            app.console
                .buffer()
                .lines
                .back()
                .unwrap()
                .search
                .contains("timed out")
        );
    }
}
