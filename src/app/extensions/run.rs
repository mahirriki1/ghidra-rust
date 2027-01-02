use super::*;
use crate::selection::MappedRanges;
use crate::type_store::{Kind, TypeId, TypeRef};

pub(super) const STALE: &str = "Program, selection or analysis changed. Run the command again.";
#[derive(Clone, PartialEq, Eq)]
pub(in crate::app) struct Binding {
    program: u64,
    sources: crate::search_text::TextBinding,
    references: u64,
    selection: u64,
    function: Option<u64>,
    pc: Option<u64>,
    comment: CommentOrigin,
    hex: Option<(u64, u64)>,
}
impl Binding {
    pub fn capture(app: &DesktopApp) -> Option<Self> {
        Some(Self {
            program: app.active_program_id(),
            sources: app.text_binding(0)?,
            references: app.reference_revision,
            selection: app.selection_generation,
            function: app.selected,
            pc: app.code_selection,
            comment: app.comment_origin,
            hex: app.hex.focused_span(),
        })
    }
    pub fn current(&self, app: &DesktopApp) -> bool {
        Self::capture(app).as_ref() == Some(self)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Link {
    Address(u64),
    Record(TypeId),
    Unmapped(u64),
}
pub(super) struct Row {
    pub link: Link,
    pub text: String,
    pub detail: String,
    pub sites: Vec<u64>,
    pub checked: bool,
}
impl Row {
    fn new(address: u64, text: String, detail: impl Into<String>) -> Self {
        Self {
            link: Link::Address(address),
            text: theme::display_label(&crop(&text, 512)),
            detail: detail.into(),
            sites: vec![],
            checked: true,
        }
    }
}

pub(super) struct Output {
    pub rows: Vec<Row>,
    pub labels: bool,
    pub note: String,
}
impl Output {
    fn new(rows: Vec<Row>, labels: bool, partial: bool, note: &str) -> Self {
        Self {
            rows,
            labels,
            note: if partial {
                format!("Limited preview · {note}")
            } else {
                note.into()
            },
        }
    }
}

pub(super) struct Run {
    pub binding: Binding,
    pub key: String,
    pub title: String,
    pub output: Output,
}
pub(super) struct Trust {
    pub run: Run,
    pub exe: runner::Executable,
    pub python: Option<String>,
    pub request: sdk::Request,
}

enum ResultKind {
    Rows(Output),
    Trust(runner::Executable, Option<String>, sdk::Request),
    Applied(transfer::Batch),
}
pub(in crate::app) struct Reply {
    run: Run,
    result: Result<ResultKind, String>,
}

fn preview(s: &str) -> String {
    if s.len() <= sdk::MAX_TEXT {
        return s.into();
    }
    format!("{}…", &s[..s.floor_char_boundary(sdk::MAX_TEXT - 3)])
}
fn request(app: &DesktopApp, scope: Scope, command: &str) -> sdk::Request {
    let mut records = Vec::new();
    let mut truncated = false;
    let mut add = |address, kind: &str, text: &str| {
        if records.len() == sdk::MAX_ROWS {
            truncated = true;
            return false;
        }
        truncated |= text.len() > sdk::MAX_TEXT;
        records.push(sdk::Record {
            address,
            kind: kind.into(),
            text: preview(text),
        });
        true
    };
    match scope {
        Scope::Notes => {
            if let Some(session) = &app.session {
                'entries: for (&pc, note) in &session.annotations {
                    for kind in CommentKind::EDITABLE {
                        let text = kind.field(note);
                        if !text.is_empty() && !add(pc, kind.title(), text) {
                            break 'entries;
                        }
                    }
                    if let Some(b) = &note.marks.bookmark
                        && !add(pc, "bookmark", &format!("{} · {}", b.category, b.text))
                    {
                        break;
                    }
                }
            }
        }
        Scope::Strings => {
            for s in &app.strings {
                if !add(s.address, &s.encoding, &s.text) {
                    break;
                }
            }
        }
        Scope::Functions => {
            if let Some(info) = &app.info {
                for f in &info.functions {
                    if !add(
                        f.address,
                        "function",
                        app.reference_name(f.address).unwrap_or(&f.name),
                    ) {
                        break;
                    }
                }
            }
        }
    }
    sdk::Request {
        api_version: sdk::VERSION,
        command: command.into(),
        scope,
        truncated,
        records,
    }
}

fn label_for(s: &StringEntry) -> String {
    let stem = s
        .text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .take(5)
        .collect::<Vec<_>>()
        .join("_")
        .to_ascii_lowercase();
    format!("s_{:.40}_{:x}", stem, s.address)
}

struct Data {
    sections: Vec<SectionInfo>,
    linkage: Option<Arc<crate::linkage::Linkage>>,
    named: BTreeSet<u64>,
}
impl Data {
    fn capture(app: &DesktopApp, info: &BinaryInfo) -> Self {
        let named = app
            .session
            .iter()
            .flat_map(|s| s.annotations.iter())
            .filter_map(|(&pc, n)| (!n.label.is_empty()).then_some(pc))
            .collect();
        Self {
            sections: info.sections.clone(),
            linkage: app.linkage.prepared().map(|l| l.shared_linkage()),
            named,
        }
    }
    fn eligible(mut self, strings: &[StringEntry]) -> Result<BTreeSet<u64>, String> {
        if let Some(table) = self.linkage {
            self.named
                .extend(table.exports.iter().filter_map(|e| e.target.address()));
            self.named
                .extend(table.imports.iter().filter_map(|i| i.slot));
            self.named.extend(table.locations.iter().map(|l| l.address));
        }
        let code = MappedRanges::new(
            &self
                .sections
                .iter()
                .filter(|s| s.executable)
                .cloned()
                .collect::<Vec<_>>(),
        )?;
        let data = MappedRanges::new(&self.sections)?;
        Ok(strings
            .iter()
            .filter_map(|s| {
                let len = s.evidence_length().ok()??;
                (!self.named.contains(&s.address)
                    && !code.contains(s.address)
                    && data.backs_span(s.address, len))
                .then_some(s.address)
            })
            .collect())
    }
}

fn lens(
    op: Op,
    strings: Vec<StringEntry>,
    index: Option<Arc<crate::call_analysis::CallIndex>>,
    data: Data,
    limited: bool,
    stop: &AtomicBool,
) -> Result<Output, String> {
    let labels = op == Op::Labels;
    let allowed = if labels {
        data.eligible(&strings)?
    } else {
        BTreeSet::new()
    };
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    let mut partial = limited;
    for s in strings {
        if stop.load(Ordering::Relaxed) {
            return Err("Canceled".into());
        }
        if !seen.insert(s.address) {
            continue;
        }
        let row = if labels {
            if !allowed.contains(&s.address) {
                continue;
            }
            Row::new(
                s.address,
                label_for(&s),
                theme::display_label(&crop(&s.text, 60)),
            )
        } else {
            let idx = index
                .as_ref()
                .ok_or("Run function discovery with data references first")?;
            if idx.report.data.is_none() && idx.report.addresses.is_none() {
                return Err("Run discovery with data references enabled".into());
            }
            let loads = idx
                .data_incoming
                .get(&s.address)
                .map_or(&[][..], Vec::as_slice);
            let ptrs = idx
                .address_incoming
                .get(&s.address)
                .map_or(&[][..], Vec::as_slice);
            let count = loads.len() + ptrs.len();
            if (count > 0) != (op == Op::Referenced) {
                continue;
            }
            let mut row = Row::new(s.address, s.text, format!("{count} refs"));
            row.sites = loads
                .iter()
                .map(|&i| idx.report.data.as_ref().unwrap().references[i].address)
                .chain(
                    ptrs.iter()
                        .map(|&i| idx.report.addresses.as_ref().unwrap().references[i].address),
                )
                .take(32)
                .collect();
            row
        };
        if rows.len() == sdk::MAX_ROWS {
            partial = true;
            break;
        }
        rows.push(row);
    }
    Ok(Output::new(
        rows,
        labels,
        partial,
        if labels {
            "Unnamed non-executable data only"
        } else {
            "Exact loaded references only · coverage may be partial"
        },
    ))
}

impl DesktopApp {
    fn publish_console_rows(&mut self) {
        self.console_activity();
        if let Some(run) = &self.extensions.output {
            self.console.output(
                &run.title,
                &run.output.note,
                run.output.rows.iter().map(|row| {
                    let pc = match row.link {
                        Link::Address(pc) => Some(pc),
                        _ => None,
                    };
                    (pc, row.text.as_str(), row.detail.as_str())
                }),
            );
        }
    }

    pub(in crate::app) fn extension_guards(&self) -> crate::save_guards::Capture {
        let mut guards = self.other_tab_guards();
        guards.binary(self.binary_protection.as_ref(), self.info.as_ref());
        guards
    }
    fn start_job(
        &mut self,
        ctx: &egui::Context,
        run: Run,
        choose: bool,
        work: impl FnOnce(&AtomicBool) -> Result<ResultKind, String> + Send + 'static,
    ) {
        let stop = Arc::new(AtomicBool::new(false));
        self.extensions.stop = Some(stop.clone());
        self.extensions.open = !choose;
        self.file_task(ctx, move || {
            FileEvent::ExtensionReply(Box::new(Reply {
                result: work(&stop),
                run,
            }))
        });
    }

    pub(super) fn run_command(&mut self, key: &str, ctx: &egui::Context) -> Result<(), String> {
        let cat = self.preferences.catalog().ok_or("No preferences")?;
        let (pkg, cmd) = key.split_once('/').ok_or("Missing command")?;
        let item = cat
            .packages()
            .into_iter()
            .find(|p| p.enabled && p.meta.id == pkg)
            .ok_or("Extension disabled or removed")?;
        let (_, title, op) = *item
            .commands
            .iter()
            .find(|(id, _, _)| *id == cmd)
            .ok_or("Unknown command")?;
        let labels = item.meta.labels && matches!(op, Op::Labels | Op::Tool);
        if labels && cat.denied.iter().any(|s| s == pkg) {
            return Err("Label proposals denied in Permissions".into());
        }
        self.extensions
            .record(format!("{} · {title}", item.meta.name));
        if let Op::Desktop(action) = op {
            self.run_action(action, ctx);
            return Ok(());
        }
        self.extensions.select(pkg);
        self.extensions.output = None;
        if matches!(op, Op::Search | Op::Markers | Op::Wide) {
            let search = cat.search(key)?;
            self.run_search(search, ctx);
            return Ok(());
        }
        let info = self.info.as_ref().ok_or("Open a program")?;
        let run = Run {
            binding: Binding::capture(self).ok_or(STALE)?,
            key: key.into(),
            title: title.to_string(),
            output: Output::new(vec![], labels, false, ""),
        };
        let sender = self.file_dialogs.sender();
        let initial = self.dialog_directory();
        match op {
            Op::Referenced | Op::Unreferenced | Op::Labels => {
                if !self.strings_scanned && self.strings.is_empty() {
                    return Err("Run Analysis → Auto analyze with strings enabled first".into());
                }
                let strings = self
                    .strings
                    .iter()
                    .take(MAX_STRING_RESULTS)
                    .cloned()
                    .collect::<Vec<_>>();
                let limited = self.strings_truncated || strings.len() < self.strings.len();
                let index = self.call_index.clone();
                let data = Data::capture(self, info);
                self.start_job(ctx, run, false, move |stop| {
                    lens(op, strings, index, data, limited, stop).map(ResultKind::Rows)
                })
            }
            Op::Tasks | Op::Bookmarks | Op::Tool => {
                let scope = item.tool.map_or(Scope::Notes, |t| t.scope);
                let request = request(self, scope, cmd);
                if request.records.is_empty() {
                    return Err(format!("No loaded {scope:?} records to send"));
                }
                let python = item.python();
                let guards = self.extension_guards();
                self.start_job(ctx, run, true, move |_| {
                    let path = request_file(&sender, FileDialogKind::ExtensionTool, None)
                        .ok_or("Canceled")?;
                    let exe = runner::Executable::inspect(path, &guards.resolve()?)?;
                    Ok(ResultKind::Trust(exe, python, request))
                })
            }
            Op::Symbols | Op::Comments => {
                if !info.loader.automatic() || info.format == "Raw" {
                    return Err(transfer::MIGRATION_LOADER_ERROR.into());
                }
                let (arch, hash, sections) = (
                    info.architecture.clone(),
                    info.sha256.clone(),
                    info.sections.clone(),
                );
                self.start_job(ctx, run, true, move |stop| {
                    let path = request_file(&sender, FileDialogKind::ExtensionXml, initial)
                        .ok_or("Canceled")?;
                    let ranges = MappedRanges::new(&sections)?;
                    let values =
                        transfer::preview_xml(&path, &arch, &hash, op == Op::Comments, stop)?;
                    let limited = values.len() > sdk::MAX_ROWS;
                    let rows = values
                        .into_iter()
                        .take(sdk::MAX_ROWS)
                        .map(|(pc, text)| {
                            let mut row = Row::new(pc, text, "XML");
                            if !ranges.contains(pc) {
                                row.link = Link::Unmapped(pc);
                                row.detail = "Unmapped".into()
                            }
                            row
                        })
                        .collect();
                    Ok(ResultKind::Rows(Output::new(
                        rows,
                        false,
                        limited,
                        "Preview only · unverified XML addresses",
                    )))
                })
            }
            Op::Callers | Op::Callees => {
                let function = self.selected.ok_or("Select a function first")?;
                let index = self
                    .call_index
                    .clone()
                    .ok_or("Run function discovery first")?;
                let incoming = op == Op::Callers;
                let indices = if incoming {
                    &index.incoming
                } else {
                    &index.outgoing
                };
                let mut rows = Vec::new();
                let sites = indices.get(&function).map_or(&[][..], Vec::as_slice);
                for &i in sites.iter().take(sdk::MAX_ROWS) {
                    let call = &index.report.references[i];
                    let pc = if incoming { call.caller } else { call.target };
                    let mut row = Row::new(
                        pc,
                        self.reference_name(pc).unwrap_or("Direct target").into(),
                        format!("at {:X}", call.address),
                    );
                    row.sites.push(call.address);
                    rows.push(row)
                }
                self.extensions.output = Some(Run {
                    output: Output::new(
                        rows,
                        false,
                        sites.len() > sdk::MAX_ROWS,
                        "Loaded direct call sites · coverage may be partial",
                    ),
                    ..run
                });
                self.publish_console_rows();
                self.extensions.open = true
            }
            Op::Structures | Op::Prototypes => {
                let types = self.types.clone();
                let abi = crate::project::type_abi(info)?;
                let signatures = &self.session.as_ref().ok_or(STALE)?.signatures;
                let limited = signatures.len() > sdk::MAX_ROWS;
                let sigs = signatures
                    .iter()
                    .take(sdk::MAX_ROWS)
                    .map(|s| {
                        (
                            s.clone(),
                            crop(self.reference_name(s.function).unwrap_or("function"), 100),
                        )
                    })
                    .collect::<Vec<_>>();
                self.start_job(ctx, run, false, move |stop| {
                    let store = types.store();
                    let mut rows = Vec::new();
                    if op == Op::Structures {
                        let mut layouts = store.layouts(abi);
                        for r in store
                            .records()
                            .filter(|r| matches!(r.kind, Kind::Struct(_)))
                        {
                            if stop.load(Ordering::Relaxed) {
                                return Err("Canceled".into());
                            }
                            if rows.len() == sdk::MAX_ROWS {
                                return Ok(ResultKind::Rows(Output::new(
                                    rows,
                                    false,
                                    true,
                                    "Project structures",
                                )));
                            }
                            let size = layouts.record(TypeRef::User(r.id))?.layout.size;
                            let mut row = Row::new(0, r.name.clone(), format!("{size} B"));
                            row.link = Link::Record(r.id);
                            rows.push(row)
                        }
                    } else {
                        for (s, name) in sigs {
                            let describe = |ty: signatures::SignatureType| {
                                crop(&store.describe_type(&ty.ty()), 96)
                            };
                            let mut args = s
                                .parameters
                                .iter()
                                .map(|p| format!("{} {}", describe(p.ty), p.name))
                                .collect::<Vec<_>>();
                            if s.arguments == signatures::ArgumentMode::Variadic {
                                args.push("...".into())
                            }
                            rows.push(Row::new(
                                s.function,
                                format!("{} {name}({})", describe(s.return_type), args.join(", ")),
                                s.convention.label(),
                            ))
                        }
                    }
                    Ok(ResultKind::Rows(Output::new(
                        rows,
                        false,
                        op == Op::Prototypes && limited,
                        "Saved project definitions",
                    )))
                })
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    pub(super) fn trust_once(&mut self, ctx: &egui::Context) -> Result<(), String> {
        let Trust {
            run,
            exe,
            python,
            request,
        } = self.extensions.trust.take().ok_or(STALE)?;
        self.check_run(&run)?;
        let labels = run.output.labels;
        let data = if labels {
            let strings = self
                .strings
                .iter()
                .take(sdk::MAX_ROWS)
                .cloned()
                .collect::<Vec<_>>();
            Some((
                Data::capture(self, self.info.as_ref().ok_or(STALE)?),
                strings,
            ))
        } else {
            None
        };
        let guards = self.extension_guards();
        self.start_job(ctx, run, false, move |stop| {
            let records = runner::execute(exe, guards, python, &request, stop)?;
            let mut rows = vec![];
            let mut seen = BTreeSet::new();
            let allowed = data
                .map(|(data, strings)| data.eligible(&strings))
                .transpose()?;
            for r in records {
                if let Some(allowed) = &allowed {
                    if !seen.insert(r.address) || !valid_label(&r.text) {
                        return Err("Invalid or duplicate label proposal".into());
                    }
                    if !allowed.contains(&r.address) {
                        continue;
                    }
                }
                rows.push(Row::new(
                    r.address,
                    r.text,
                    if labels { "Label" } else { "Tool" },
                ));
            }
            Ok(ResultKind::Rows(Output::new(
                rows,
                labels,
                request.truncated,
                "External analyzer · unverified results",
            )))
        });
        Ok(())
    }

    fn check_run(&self, run: &Run) -> Result<(), String> {
        if !run.binding.current(self)
            || !self
                .preferences
                .catalog()
                .is_some_and(|c| c.actions().any(|(k, _)| k == run.key))
        {
            return Err(STALE.into());
        }
        Ok(())
    }

    pub(super) fn apply_selected(&mut self, ctx: &egui::Context) -> Result<(), String> {
        let mut run = self.extensions.output.take().ok_or(STALE)?;
        self.check_run(&run)?;
        if !run.output.labels || self.navigation_commands_blocked() {
            return Err(STALE.into());
        }
        let mut labels = vec![];
        for row in run.output.rows.iter().filter(|r| r.checked) {
            let Link::Address(pc) = row.link else {
                return Err(STALE.into());
            };
            if !valid_label(&row.text) {
                return Err("Invalid label".into());
            }
            labels.push((pc, row.text.clone()));
        }
        if labels.is_empty() {
            return Err("No labels selected".into());
        }
        let current = self.info.as_ref().ok_or(STALE)?;
        let data = Data::capture(self, current);
        if labels
            .iter()
            .any(|(pc, _)| function_at(&current.functions, *pc).is_some())
        {
            return Err(STALE.into());
        }
        let info = info_without_functions(current);
        let strings = self
            .strings
            .iter()
            .take(MAX_STRING_RESULTS)
            .cloned()
            .collect::<Vec<_>>();
        let session = self.session.as_ref().ok_or(STALE)?.bounded_copy()?;
        let guard = self
            .binary_protection
            .clone()
            .ok_or("No protected binary")?;
        run.output.rows.retain(|r| !r.checked);
        self.start_job(ctx, run, false, move |_| {
            guard.ensure_bound(&info.sha256)?;
            guard.verify_current_snapshot()?;
            let allowed = data.eligible(&strings)?;
            if labels.iter().any(|(pc, _)| !allowed.contains(pc)) {
                return Err(STALE.into());
            }
            transfer::prepare_labels(info, session, labels).map(ResultKind::Applied)
        });
        Ok(())
    }

    pub(in crate::app) fn finish_extension(&mut self, reply: Reply, ctx: &egui::Context) {
        let Reply { mut run, result } = reply;
        let canceled = self
            .extensions
            .stop
            .take()
            .is_none_or(|s| s.load(Ordering::Relaxed));
        self.extensions.open = false;
        let result = if canceled {
            Err("Canceled".into())
        } else if self.navigation_commands_blocked() {
            Err(STALE.into())
        } else {
            self.check_run(&run).and(result)
        };
        match result {
            Ok(ResultKind::Trust(exe, python, request)) => {
                self.extensions.trust = Some(Trust {
                    run,
                    exe,
                    python,
                    request,
                })
            }
            Ok(ResultKind::Rows(output)) => {
                self.extensions
                    .record(format!("{} · {} rows", run.title, output.rows.len()));
                self.extensions.output = Some(Run { output, ..run });
                self.publish_console_rows();
            }
            Ok(ResultKind::Applied(batch)) => {
                let count = batch.affected().count();
                let edit = self.swap_annotations(batch, ctx);
                self.record_edit(edit);
                run.binding = Binding::capture(self).expect("current program");
                self.extensions.undo = Some(run.binding.clone());
                self.extensions.record(format!("Applied {count} labels"));
                self.extensions.output = Some(run);
            }
            Err(e) => self.extensions.fail(e),
        }
        self.extensions.open = true;
    }
}

fn valid_label(s: &str) -> bool {
    s.len() <= MAX_FUNCTION_NAME_BYTES
        && s.as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
