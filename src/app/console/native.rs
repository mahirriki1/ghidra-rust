use super::*;

impl Mode {
    pub(super) fn commands(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Native => &[
                ("function", "Current function"),
                ("calls", "Direct calls from current function"),
                ("xrefs", "To current function or specified symbol / address"),
                ("strings", "Loaded strings · optional text filter"),
                ("functions", "Functions · optional name filter"),
                ("goto ", "Go to symbol, address or file(offset)"),
                ("decode", "Decode selected or specified bytes"),
                ("extensions", "Open Extensions"),
                ("help", "Browse commands"),
                ("clear", "Clear output"),
            ],
            Self::Debug => &[
                ("status", "Live session"),
                ("where", "Instruction pointer"),
                ("registers", "Selected register snapshot"),
                ("backtrace", "Call stack"),
                ("step", "Step into"),
                ("next", "Step over"),
                ("finish", "Step out"),
                ("continue", "Resume execution"),
                ("pause", "Pause execution"),
                ("help", "Browse commands"),
                ("clear", "Clear output"),
            ],
            Self::Python => &[
                ("current_function()", "Selected function"),
                ("references_to(\"\")", "Enter an exact symbol or address"),
                ("strings()", "Loaded string preview"),
                ("strings().filter(\"\")", "Filter the preview"),
                ("len(strings())", "Count preview rows"),
                ("help()", "Read-only helpers"),
                ("clear", "Clear output"),
            ],
            Self::Output => &[],
        }
    }
}

pub(super) struct Scan {
    binding: crate::search_text::TextBinding,
    strings: bool,
    needle: String,
    index: usize,
    found: Vec<Line>,
}

#[derive(serde::Serialize)]
pub(super) struct Reference {
    pub address: u64,
    pub owner: u64,
    pub target: u64,
    pub kind: &'static str,
}

impl DesktopApp {
    pub(super) fn console_function(&self) -> Result<u64, String> {
        let pc = self.selected.ok_or("Select a function first")?;
        if let Some(view) = self.view()
            && (view.address == pc || self.listing().contains(pc))
        {
            return Ok(view.address);
        }
        self.observed_owner(pc)
            .or_else(|| self.reference_name(pc).map(|_| pc))
            .ok_or_else(|| "Select a known function or instruction first".into())
    }

    pub(super) fn console_refs(&self, target: u64) -> Result<Vec<Reference>, String> {
        let index = self
            .call_index
            .as_ref()
            .ok_or("Run function discovery to load references")?;
        let mut rows = Vec::new();
        for &i in index
            .incoming
            .get(&target)
            .into_iter()
            .flatten()
            .take(ROW_LIMIT + 1)
        {
            let r = &index.report.references[i];
            rows.push(Reference {
                address: r.address,
                owner: r.caller,
                target,
                kind: "call",
            });
        }
        if let Some(data) = &index.report.data {
            for &i in index
                .data_incoming
                .get(&target)
                .into_iter()
                .flatten()
                .take(ROW_LIMIT + 1 - rows.len())
            {
                let r = &data.references[i];
                rows.push(Reference {
                    address: r.address,
                    owner: r.function,
                    target,
                    kind: "data",
                });
            }
        }
        if let Some(addresses) = &index.report.addresses {
            for &i in index
                .address_incoming
                .get(&target)
                .into_iter()
                .flatten()
                .take(ROW_LIMIT + 1 - rows.len())
            {
                let r = &addresses.references[i];
                rows.push(Reference {
                    address: r.address,
                    owner: r.function,
                    target,
                    kind: "address taken",
                });
            }
        }
        Ok(rows)
    }

    pub(super) fn console_reference(&self, r: &Reference) -> Line {
        let mut line = Line::default()
            .address(
                r.address,
                Link::Site {
                    owner: r.owner,
                    revision: (self.revision, self.reference_revision),
                    address: r.address,
                },
            )
            .text(r.kind, theme::SYNTAX_KEYWORD)
            .text("→", theme::MUTED);
        if let Some(name) = self.reference_name(r.target) {
            line = line.text(name, theme::SYNTAX_TYPE);
        }
        if self.info.as_ref().is_some_and(|info| {
            info.sections
                .iter()
                .any(|s| r.target >= s.address && r.target - s.address < s.size)
        }) {
            line = line.address(r.target, Link::Mapped(r.target));
        } else {
            line = line.text(&format!("{:08X} (unmapped)", r.target), theme::MUTED);
        }
        line
    }

    fn reference_lines(&self, refs: Vec<Reference>, saved: bool) -> Vec<Line> {
        let mut lines = vec![Line::note(if saved {
            "Saved analysis · references may be partial"
        } else {
            "Loaded references · coverage may be partial"
        })];
        if refs.is_empty() {
            lines.push(Line::note("No matching references in loaded results"));
        }
        for (i, r) in refs.into_iter().enumerate() {
            if i == ROW_LIMIT {
                lines.push(Line::note("Showing first 256 references"));
                break;
            }
            lines.push(self.console_reference(&r));
        }
        lines
    }

    // Large inventories stay in the desktop. Yield between slices instead of
    // cloning all strings for a worker or scanning the whole program on Enter.
    pub(super) fn scan_console(&mut self, ctx: &egui::Context) {
        let Some(mut scan) = self.console.scan.take() else {
            return;
        };
        if !self.text_sources_current(&scan.binding) {
            self.console.buffers[Mode::Native as usize]
                .append(Line::note("Results changed. Repeat the query."));
            return;
        }
        let deadline = Instant::now() + Duration::from_millis(2);
        let info = self.info.as_ref().unwrap();
        while scan.found.len() <= ROW_LIMIT {
            let (pc, text) = if scan.strings {
                let Some(s) = self.strings.get(scan.index) else {
                    break;
                };
                (s.address, s.text.as_str())
            } else {
                let Some(f) = info.functions.get(scan.index) else {
                    break;
                };
                (f.address, self.reference_name(f.address).unwrap_or(&f.name))
            };
            scan.index += 1;
            if scan.needle.is_empty() || text.to_lowercase().contains(&scan.needle) {
                let line = Line::default().address(pc, Link::Mapped(pc));
                scan.found.push(if scan.strings {
                    line.text(&format!("\"{text}\""), theme::EDGE_TRUE)
                } else {
                    line.text(text, theme::SYNTAX_TYPE)
                });
            }
            if Instant::now() >= deadline {
                self.console.scan = Some(scan);
                ctx.request_repaint();
                return;
            }
        }
        let buffer = &mut self.console.buffers[Mode::Native as usize];
        if scan.found.is_empty() {
            buffer.append(Line::note("No match in loaded results"));
        }
        let limited = scan.found.len() > ROW_LIMIT;
        for line in scan.found.into_iter().take(ROW_LIMIT) {
            buffer.append(line);
        }
        if limited {
            buffer.append(Line::note("Showing first 256 matches · refine the filter"));
        }
    }

    pub(super) fn native_command(
        &mut self,
        input: &str,
        ctx: &egui::Context,
    ) -> Result<Vec<Line>, String> {
        let (cmd, arg) = input
            .split_once(char::is_whitespace)
            .map_or((input, ""), |(cmd, arg)| (cmd, arg.trim()));
        if cmd == "extensions" && arg.is_empty() {
            self.action_available(Command::Extensions)?;
            self.run_action(Command::Extensions, ctx);
            return Ok(vec![]);
        }
        let info = self.info.as_ref().ok_or("Open a binary or project first")?;
        match cmd {
            "function" if arg.is_empty() => {
                let pc = self.console_function()?;
                let prototype = self
                    .session
                    .as_ref()
                    .and_then(|s| s.signatures.iter().find(|sig| sig.function == pc))
                    .map(|sig| self.saved_declaration(sig));
                let name = prototype
                    .as_deref()
                    .or_else(|| self.reference_name(pc))
                    .unwrap_or("Unnamed function");
                let mut line = Line::default()
                    .address(pc, Link::Mapped(pc))
                    .text(name, theme::SYNTAX_TYPE);
                if prototype.is_some() {
                    line = line.text("Saved prototype", theme::MUTED);
                }
                if self.cached_functions {
                    line = line.text("Saved analysis", theme::WARNING);
                }
                Ok(vec![line])
            }
            "functions" | "strings" => {
                let strings = cmd == "strings";
                if strings && self.strings.is_empty() {
                    return Ok(vec![Line::note(
                        "No loaded strings · use Analysis → Find strings",
                    )]);
                }
                let cached = if strings {
                    self.cached_strings
                } else {
                    self.cached_functions
                };
                self.console.scan = Some(Scan {
                    binding: self.text_binding(0).unwrap(),
                    strings,
                    needle: arg.to_lowercase(),
                    index: 0,
                    found: vec![],
                });
                ctx.request_repaint();
                Ok(vec![Line::note(if cached {
                    "Saved analysis · loaded inventory only"
                } else {
                    "Loaded inventory only"
                })])
            }
            "calls" if arg.is_empty() => {
                let owner = self.console_function()?;
                let (rows, saved) = if let Some(view) = self.view().filter(|v| v.address == owner) {
                    (
                        view.calls
                            .iter()
                            .filter_map(|c| {
                                Some(Reference {
                                    address: c.address,
                                    owner,
                                    target: c.target?,
                                    kind: "call",
                                })
                            })
                            .take(ROW_LIMIT + 1)
                            .collect(),
                        self.cached_graph,
                    )
                } else {
                    let index = self
                        .call_index
                        .as_ref()
                        .ok_or("Load the function graph or run discovery first")?;
                    (
                        index
                            .outgoing_references(owner)
                            .take(ROW_LIMIT + 1)
                            .map(|r| Reference {
                                address: r.address,
                                owner,
                                target: r.target,
                                kind: "call",
                            })
                            .collect(),
                        self.saved_references,
                    )
                };
                Ok(self.reference_lines(rows, saved))
            }
            "xrefs" => {
                let pc = if arg.is_empty() {
                    self.console_function()?
                } else {
                    self.resolve_location(arg)?
                };
                Ok(self.reference_lines(self.console_refs(pc)?, self.saved_references))
            }
            "goto" if !arg.is_empty() => {
                let pc = self.resolve_location(arg)?;
                self.console_go(Link::Mapped(pc), ctx)?;
                Ok(vec![Line::default().address(pc, Link::Mapped(pc))])
            }
            "decode" => {
                self.action_available(Command::Decode)?;
                let pc = if arg.is_empty() {
                    self.selected
                        .ok_or("Select bytes or specify a mapped address")?
                } else {
                    self.resolve_location(arg)?
                };
                let section = info
                    .sections
                    .iter()
                    .find(|s| s.backs(pc, 1))
                    .ok_or("No file-backed bytes here")?;
                let length = (section.file_size.min(section.size) - (pc - section.address)).min(128)
                    as usize;
                self.run_action(Command::Decode, ctx);
                self.console.maximized = false;
                self.request(
                    Request::Bytes {
                        address: pc,
                        length,
                    },
                    ctx,
                );
                Ok(vec![
                    Line::default()
                        .address(pc, Link::Mapped(pc))
                        .text("Requested bytes in Decode", theme::MUTED),
                ])
            }
            _ => Err("Unknown command or argument. Type help for available commands.".into()),
        }
    }
}
