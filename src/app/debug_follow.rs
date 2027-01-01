//! A stop is a one-shot navigation request, never a permanent scroll lock.
//! The debugger supervisor resolves runtime mappings. This side binds them to
//! the retained static image and requires an exact engine instruction.
use super::*;
use crate::debugger::live::{RuntimePc, Status, StopView};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt};

type Stamp = (u64, i64, i64, i64, i64);
type Checked = Result<Stamp, &'static str>;
fn verify(source: &BinaryProtection, pc: &RuntimePc, offset: u64, known: Option<Stamp>) -> Checked {
    let file = source.retained_file();
    #[cfg(unix)]
    let stamp = || {
        file.metadata()
            .map(|m| {
                (
                    m.len(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec(),
                )
            })
            .map_err(|_| "Cannot inspect retained image")
    };
    #[cfg(windows)]
    let stamp = || {
        use std::os::windows::fs::MetadataExt;
        file.metadata()
            .map(|m| {
                (
                    m.file_size(),
                    m.last_write_time() as i64,
                    m.creation_time() as i64,
                    0,
                    0,
                )
            })
            .map_err(|_| "Cannot inspect retained image")
    };
    let before = stamp()?;
    if known != Some(before) {
        source
            .verify_current_snapshot()
            .map_err(|_| "Static image changed · reopen it")?;
    }
    let mut bytes = [0; 15];
    let span = bytes
        .get_mut(..pc.bytes.len())
        .ok_or("Invalid live instruction")?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        if file.seek_read(span, offset).ok() != Some(span.len()) {
            return Err("Cannot verify instruction bytes");
        }
    }
    #[cfg(unix)]
    file.read_exact_at(span, offset)
        .map_err(|_| "Cannot verify instruction bytes")?;
    if before != stamp()? {
        return Err("Image changed while checking");
    }
    if span != pc.bytes {
        return Err("Modified runtime code · live listing only");
    }
    Ok(before)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    image: u64,
    session: u64,
    stop: u64,
    thread: u32,
    listing_revision: Option<u64>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Cursor {
    generation: u64,
    selected: Option<u64>,
    revision: u64,
}

// Browsing a listing is a request for one particular debugger reply. Another
// inspection at the same stop can replace the listing without advancing RIP.
#[derive(Clone, Copy)]
struct Browse {
    revision: u64,
    address: u64,
    cursor: Cursor,
    departure: Option<crate::linkage_ui::Place>,
}

struct Check {
    key: Key,
    cursor: Cursor,
    receiver: Receiver<Checked>,
}
#[derive(Default)]
pub(super) struct Follow {
    binding: (u64, u64),
    browse: Option<Browse>,
    stamp: Option<Stamp>,
    check: Option<Check>,
    handled: Option<Key>,
    pending: Option<(u64, u64, Cursor)>,
    counted: Option<u64>,
    pub(super) active: Option<(u64, u64)>,
    pub(super) blocks: crate::graph::BlockCounts,
}

impl DesktopApp {
    /// The compact debugger is a read-only projection of the verified stop.
    /// Never substitute whichever function happens to be open in Analysis.
    pub(super) fn debug_source_view(&self, ui: &mut egui::Ui) {
        let Some((owner, pc)) = self.debug_follow.active.filter(|_| {
            !self.live_debugger.manual
                && self.live_debugger.snapshot().is_some_and(|s| {
                    !s.pending
                        && matches!(s.status, Status::Paused(_))
                        && s.view.is_some_and(|v| {
                            v.frame == 0
                                && self.debug_follow.handled
                                    == Some(Key {
                                        image: self.generation,
                                        session: self.live_debugger.session_epoch,
                                        stop: v.stop_number,
                                        thread: v.thread,
                                        listing_revision: None,
                                    })
                        })
                })
        }) else {
            ui.weak(if self.info.is_none() {
                "Open the same executable in Analysis to link pseudocode."
            } else {
                &self.live_debugger.mapping
            });
            return;
        };
        let Some(code) = self.code.as_deref().filter(|code| {
            code.address() == owner && self.view().is_some_and(|v| v.address == owner)
        }) else {
            ui.weak(if self.pending.is_some() {
                "Decompilation pending…"
            } else {
                "No pseudocode for this stop."
            });
            return;
        };
        if self.saved_analysis {
            ui.colored_label(theme::WARNING, "Saved analysis");
        }
        // The same exact engine ranges used by the static listing are
        // available after select_live_pc, including disjoint expressions.
        let ranges = if self.semantic.addresses.len() == 1 && self.semantic.addresses.contains(&pc)
        {
            self.semantic.ranges.as_slice()
        } else {
            &[]
        };
        let id = ui.scope_id().with("debug-source-stop");
        let key = (
            self.live_debugger.session_epoch,
            self.code_text_revision,
            pc,
        );
        let changed = ui.data_mut(|data| {
            if data.get_temp(id) == Some(key) {
                return false;
            }
            data.insert_temp(id, key);
            true
        });
        let reveal = ranges
            .first()
            .filter(|_| changed)
            .map(|r| code.lines().partition_point(|(_, end)| *end <= r.start));
        let width = theme::glyph_width(ui) * (self.code_chars as f32 + 7.);
        theme::rows::<()>(
            ui,
            ("debug-source", owner),
            code.lines().len(),
            23.,
            width,
            reveal,
            |ui, i, rect| {
                let (start, end) = code.lines()[i];
                let line = code.text()[start..end].trim_end_matches(['\r', '\n']);
                let length = decompiler_line_len(line);
                let current = ranges
                    .get(ranges.partition_point(|r| r.end <= start))
                    .is_some_and(|r| r.start < start + length);
                if current {
                    theme::paint_row_selection(ui, rect);
                }
                let p = ui.painter();
                p.text(
                    rect.left_center() + egui::vec2(31., 0.),
                    egui::Align2::RIGHT_CENTER,
                    (i + 1).to_string(),
                    egui::FontId::monospace(12.),
                    if current {
                        theme::WARNING
                    } else {
                        theme::MUTED
                    },
                );
                let mut job = code
                    .highlighted()
                    .line_job(code.text(), start..start + length, 13.);
                self.preferences.appearance().tint(&mut job);
                if length < line.len() {
                    job.append("…", 0., theme::mono_format(theme::MUTED));
                }
                let galley = p.layout_job(job);
                p.galley(
                    rect.left_center() + egui::vec2(44., -galley.size().y * 0.5),
                    galley,
                    theme::TEXT,
                );
                None
            },
        );
    }

    pub(super) fn browse_live_address(&mut self, address: u64, revision: u64) {
        self.debug_follow.browse = Some(Browse {
            revision,
            address,
            cursor: self.debug_cursor(),
            departure: self.current_place(),
        });
        self.debug_follow.active = None;
        self.live_debugger.mapping = format!("Checking live address {address:#x}…");
    }

    fn debug_cursor(&self) -> Cursor {
        Cursor {
            generation: self.selection_generation,
            selected: self.selected,
            revision: self.revision,
        }
    }

    pub(super) fn follow_debug_stop(&mut self, ctx: &egui::Context) {
        if self.live_debugger.history.open {
            // A recorded stop never moves the live cursor or contributes to
            // the live session's graph overlay. Recheck the paused address
            // once on return, keeping counted intact to avoid a second hit.
            self.debug_follow.browse = None;
            self.debug_follow.pending = None;
            self.debug_follow.active = None;
            self.debug_follow.handled = None;
            self.debug_follow.check = None;
            return;
        }
        let binding = (self.generation, self.live_debugger.session_epoch);
        if self.debug_follow.binding != binding {
            self.live_debugger.recent.clear();
            let check = self.debug_follow.check.take();
            self.debug_follow = Follow {
                binding,
                check,
                ..Default::default()
            };
        }
        let Some(snapshot) = self.live_debugger.snapshot() else {
            if self.debug_follow.handled.is_some()
                || !self.debug_follow.blocks.is_empty()
                || self.debug_follow.check.is_some()
                || self.debug_follow.browse.is_some()
            {
                self.debug_follow = Follow::default();
            }
            self.live_debugger.recent.clear();
            return;
        };
        if snapshot.pending {
            return;
        }
        let Some(view) = snapshot
            .view
            .filter(|_| matches!(snapshot.status, Status::Paused(_)))
        else {
            self.debug_follow.browse = None;
            self.debug_follow.active = None;
            self.debug_follow.pending = None;
            self.debug_follow.handled = None;
            self.live_debugger.mapping.clear();
            return;
        };
        self.follow_paused(ctx, &view, snapshot.revision);
    }

    fn follow_paused(&mut self, ctx: &egui::Context, view: &StopView, revision: u64) {
        let browse = self
            .debug_follow
            .browse
            .filter(|request| self.live_debugger.manual && request.revision == revision);
        self.debug_follow.browse = browse;
        let key = Key {
            image: self.generation,
            session: self.live_debugger.session_epoch,
            stop: view.stop_number,
            thread: view.thread,
            listing_revision: browse.map(|request| request.revision),
        };
        if self.debug_follow.handled != Some(key) {
            self.debug_follow.active = None;
            self.debug_follow.pending = None;
        }
        if browse.is_none() && (self.live_debugger.manual || view.frame != 0) {
            self.debug_follow.handled = None;
            self.debug_follow.pending = None;
            self.debug_follow.active = None;
            self.live_debugger.mapping = if view.frame != 0 {
                "Select frame 0 to follow RIP"
            } else {
                "Manual navigation"
            }
            .into();
            return;
        }
        if self.navigation_shortcuts_blocked(ctx) {
            return;
        }
        let runtime = if let Some(request) = browse {
            if self.debug_follow.handled != Some(key) && request.cursor != self.debug_cursor() {
                self.live_debugger.mapping = "Navigation cancelled by selection or edit".into();
                self.debug_follow.handled = Some(key);
                return;
            }
            let Some(runtime) = view.listing_runtime.as_ref().filter(|runtime| {
                runtime.address == request.address
                    && view.listing.first().is_some_and(|row| {
                        row.address == request.address && row.bytes == runtime.bytes
                    })
            }) else {
                self.live_debugger.mapping = "No executable file mapping for this address".into();
                return;
            };
            runtime
        } else {
            let Some(runtime) = view.runtime.as_ref() else {
                self.live_debugger.mapping = "No executable file mapping for RIP".into();
                return;
            };
            runtime
        };
        if self.debug_follow.handled == Some(key) {
            if let Some((owner, pc, cursor)) = self.debug_follow.pending {
                if cursor != self.debug_cursor() {
                    self.debug_follow.pending = None;
                    self.live_debugger.mapping = "Follow cancelled by navigation or edit".into();
                } else if self.view().is_some_and(|v| v.address == owner) {
                    self.debug_follow.pending = None;
                    self.select_live_pc(owner, pc, runtime, key.stop);
                }
            } else if browse.is_some_and(|request| request.cursor != self.debug_cursor()) {
                self.debug_follow.browse = None;
                self.live_debugger.mapping = "Manual navigation".into();
            }
            return;
        }
        let (Some(info), Some(source)) = (&self.info, &self.binary_protection) else {
            self.live_debugger.mapping = "Open the same binary for static navigation".into();
            return;
        };
        if source.file_identity() != runtime.identity || source.ensure_bound(&info.sha256).is_err()
        {
            self.live_debugger.mapping = "Address is outside the open image".into();
            self.debug_follow.handled = Some(key);
            return;
        }
        let Some(pc) = runtime.static_address(info) else {
            self.live_debugger.mapping = "No unique executable static mapping".into();
            self.debug_follow.handled = Some(key);
            return;
        };
        if let Some(check) = &self.debug_follow.check {
            let result = match check.receiver.try_recv() {
                Err(TryRecvError::Empty) => {
                    // A worker wake can coincide with the frame that polls
                    // this channel. Retry only while verification is pending.
                    ctx.request_repaint_after(Duration::from_millis(60));
                    return;
                }
                Err(TryRecvError::Disconnected) => Err("Image check interrupted"),
                Ok(result) => result,
            };
            let check = self.debug_follow.check.take().unwrap();
            if check.key != key {
                ctx.request_repaint();
                return;
            }
            self.debug_follow.handled = Some(key);
            if check.cursor != self.debug_cursor() {
                self.live_debugger.mapping = "Follow cancelled by navigation or edit".into();
                return;
            }
            match result {
                Ok(stamp) => self.debug_follow.stamp = Some(stamp),
                Err(reason) => {
                    self.live_debugger.mapping = reason.into();
                    return;
                }
            }
        } else {
            let (tx, receiver) = std::sync::mpsc::sync_channel(1);
            let source = source.clone();
            #[cfg(unix)]
            let offset = runtime.offset;
            #[cfg(windows)]
            let Some((_, offset)) = runtime.resolve(info) else {
                return;
            };
            let runtime = runtime.clone();
            let stamp = self.debug_follow.stamp;
            let wake = ctx.clone();
            if std::thread::Builder::new()
                .name("verify-live-pc".into())
                .spawn(move || {
                    let _ = tx.send(verify(&source, &runtime, offset, stamp));
                    wake.request_repaint();
                })
                .is_err()
            {
                self.debug_follow.handled = Some(key);
                self.live_debugger.mapping = "Cannot start image check".into();
                return;
            }
            self.debug_follow.check = Some(Check {
                key,
                cursor: self.debug_cursor(),
                receiver,
            });
            self.live_debugger.mapping = "Checking image…".into();
            // A cached check often finishes during this same frame.
            ctx.request_repaint();
            return;
        }
        // A symbol displacement is only a candidate for loading a graph.
        // It never creates an instruction, a function or a pseudocode link.
        let owner = function_at(&info.functions, pc)
            .map(|f| f.address)
            .or_else(|| {
                self.view()
                    .filter(|_| self.listing().contains(pc))
                    .map(|v| v.address)
            })
            .or_else(|| self.program.cache.owner_of(pc))
            .or_else(|| {
                pc.checked_sub(runtime.function_delta?)
                    .and_then(|a| function_at(&info.functions, a))
                    .map(|f| f.address)
            });
        let Some(owner) = owner else {
            self.live_debugger.mapping = format!("Static {pc:#x} · no known function");
            return;
        };
        if self.view().is_none_or(|v| v.address != owner) {
            self.navigate_to(owner, None, false, ctx);
            if self.view().is_none() {
                self.live_debugger.mapping = format!("Loading static function {owner:#x}…");
                self.debug_follow.pending = Some((owner, pc, self.debug_cursor()));
                return;
            }
        }
        self.select_live_pc(owner, pc, runtime, key.stop);
    }

    fn select_live_pc(&mut self, owner: u64, pc: u64, runtime: &RuntimePc, stop: u64) {
        let listing = self.listing();
        let Some(row) = listing.position(pc) else {
            self.live_debugger.mapping = format!("Static {pc:#x} · no exact instruction");
            return;
        };
        if listing.get(row).is_none_or(|i| i.bytes != runtime.bytes) {
            self.live_debugger.mapping = "Instruction bytes differ · live listing only".into();
            return;
        }
        if let Some(request) = self.debug_follow.browse {
            self.record_departure(request.departure, crate::linkage_ui::Place::Code(pc), owner);
        }
        self.program.cursor = None;
        self.program.follow = None;
        self.program.reveal = Some(program_listing::Reveal::Address(pc));
        self.reference_focus = None;
        self.select_instruction(pc);
        self.pending_listing_scroll = Some(row);
        if !matches!(self.tab, Tab::Graph | Tab::Listing) {
            self.tab = Tab::Listing;
        }
        // Only an observed stop can mark the graph or contribute a sample.
        let observed = self.debug_follow.browse.is_none();
        self.debug_follow.active = observed.then_some((owner, pc));
        if let Some(canvas) = self.canvas.as_mut() {
            canvas.reveal_instruction(pc);
            if observed
                && self.debug_follow.counted != Some(stop)
                && let Some(block) = canvas.block_for_instruction(pc)
            {
                let hits = Arc::make_mut(&mut self.debug_follow.blocks);
                if hits.len() < 4096 || hits.contains_key(&(owner, block)) {
                    let count = hits.entry((owner, block)).or_default();
                    *count = count.saturating_add(1);
                }
                self.debug_follow.counted = Some(stop);
                let recent = &mut self.live_debugger.recent;
                if recent.len() >= 16 {
                    recent.pop_front();
                }
                recent.push_back((stop, pc, block));
            }
        }
        self.live_debugger.mapping = format!("Live {:#x} → static {pc:#x}", runtime.address);
        let cursor = self.debug_cursor();
        if let Some(request) = &mut self.debug_follow.browse {
            request.cursor = cursor;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    fn pc() -> RuntimePc {
        RuntimePc {
            identity: FileIdentity {
                device: 3,
                inode: 9,
                inode_high: 0,
            },
            address: 0x7f001004,
            #[cfg(unix)]
            offset: 4,
            #[cfg(windows)]
            runtime_entry: 0x1004,
            bytes: vec![0x90],
            function_delta: Some(4),
        }
    }

    fn bound_image() -> (tempfile::TempDir, DesktopApp, RuntimePc) {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("image");
        let bytes = [0x90; 256];
        std::fs::write(&path, bytes).unwrap();
        let mut app = super::super::tests::semantic_app();
        let file = BinaryProtection::open(&path).unwrap();
        let info = app.info.as_mut().unwrap();
        let mut live = pc();
        #[cfg(windows)]
        {
            info.format = "PE".into();
            live.runtime_entry = live.address - 4;
        }
        live.identity = file.file_identity();
        info.source_identity = Some(live.identity);
        info.sha256 = format!("{:x}", Sha256::digest(bytes));
        app.binary_protection = Some(file.bind_snapshot(info).unwrap());
        (temp, app, live)
    }

    #[test]
    fn a_delayed_instruction_check_completes_on_an_idle_desktop() {
        let (_temp, mut app, live) = bound_image();
        app.select_instruction(0x1000);
        let view = StopView {
            stop_number: 1,
            runtime: Some(Arc::new(live)),
            ..Default::default()
        };
        // Hold the real result across a frame, as when a worker wake is
        // coalesced with the frame that first sees the new stop.
        app.follow_paused(&egui::Context::default(), &view, 1);
        let check = app.debug_follow.check.as_mut().unwrap();
        let result = check.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        check.receiver = rx;
        let ctx = egui::Context::default();
        for _ in 0..3 {
            ctx.run_ui(Default::default(), |_| {})
                .textures_delta
                .clear();
        }
        assert!(!ctx.has_requested_repaint());
        let frame = |app: &mut DesktopApp| {
            ctx.run_ui(Default::default(), |_| app.follow_paused(&ctx, &view, 1))
                .textures_delta
                .clear();
        };
        frame(&mut app);
        assert_eq!(app.selected, Some(0x1000), "wait for verified bytes");
        assert!(
            ctx.has_requested_repaint(),
            "no frame to receive the result"
        );
        tx.send(result).unwrap();
        frame(&mut app);
        assert_eq!(app.selected, Some(0x1004), "{}", app.live_debugger.mapping);
        assert_eq!(app.live_debugger.recent.len(), 1);
        for _ in 0..3 {
            frame(&mut app);
        }
        assert!(!ctx.has_requested_repaint(), "idle stop still polling");
        assert_eq!(app.live_debugger.recent.len(), 1);
    }

    #[test]
    fn explicit_listing_navigation_verifies_once_without_recording_execution() {
        let (_temp, mut app, live) = bound_image();
        let address = live.address;
        let mut view = StopView {
            stop_number: 1,
            listing: vec![crate::debugger::live::Instruction {
                address,
                bytes: live.bytes.clone(),
                function_delta: live.function_delta,
                text: "nop".into(),
            }],
            listing_runtime: Some(Arc::new(live)),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        app.live_debugger.manual = true;
        app.browse_live_address(address, 2);
        app.follow_paused(&ctx, &view, 3);
        assert!(app.debug_follow.check.is_none(), "superseded listing");
        app.browse_live_address(address, 4);
        view.listing[0].bytes[0] = 0xcc;
        app.follow_paused(&ctx, &view, 4);
        assert!(app.debug_follow.check.is_none(), "mismatched listing");
        view.listing[0].bytes[0] = 0x90;
        app.browse_live_address(address, 5);
        app.select_instruction(0x1008);
        app.follow_paused(&ctx, &view, 5);
        assert!(app.debug_follow.check.is_none(), "selection changed");

        app.browse_live_address(address, 6);
        app.follow_paused(&ctx, &view, 6);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while app.debug_follow.check.is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "image verification timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
            app.follow_paused(&ctx, &view, 6);
        }
        assert_eq!(app.selected, Some(0x1004), "{}", app.live_debugger.mapping);
        assert_eq!(app.semantic.ranges.len(), 1);
        assert!(app.debug_follow.active.is_none());
        assert!(app.debug_follow.blocks.is_empty());
        assert!(app.live_debugger.recent.is_empty());
        app.history_step(false, &ctx);
        app.follow_paused(&ctx, &view, 6);
        assert!(app.debug_follow.browse.is_none());
        assert_eq!(
            app.selected,
            Some(0x1008),
            "same reply must not steal focus"
        );
    }

    #[test]
    fn only_an_exact_unmodified_instruction_selects_pseudocode() {
        let mut app = super::super::tests::semantic_app();
        app.tab = Tab::Graph;
        let history = app.history.clone();
        let mut live = pc();
        live.bytes[0] = 0xcc;
        app.select_live_pc(0x1000, 0x1004, &live, 1);
        assert!(app.debug_follow.active.is_none());
        assert!(app.semantic.ranges.is_empty());
        live.bytes[0] = 0x90;
        app.select_live_pc(0x1000, 0x1003, &live, 1);
        assert!(app.debug_follow.active.is_none());
        app.select_live_pc(0x1000, 0x1004, &live, 1);
        assert_eq!(app.selected, Some(0x1004));
        assert_eq!(app.pending_listing_scroll, Some(1));
        assert_eq!(app.semantic.ranges.len(), 1);
        assert_eq!(app.tab, Tab::Graph);
        app.select_live_pc(0x1000, 0x1004, &live, 1);
        assert_eq!(app.debug_follow.blocks[&(0x1000, 0x1000)], 1);
        app.select_live_pc(0x1000, 0x1000, &live, 2);
        assert!(app.semantic.ranges.is_empty());
        assert_eq!(app.history, history);
        assert_eq!(app.debug_follow.blocks[&(0x1000, 0x1000)], 2);
    }

    #[cfg(unix)]
    #[test]
    fn ambiguous_offsets_changed_bytes_and_replaced_sources_do_not_link() {
        let mut info = super::super::tests::keyboard_app().info.unwrap();
        let mut live = pc();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("image");
        let bytes = [0x90; 256];
        std::fs::write(&path, bytes).unwrap();
        let file = BinaryProtection::open(&path).unwrap();
        info.source_identity = Some(file.file_identity());
        info.sha256 = format!("{:x}", Sha256::digest(bytes));
        let source = file.bind_snapshot(&info).unwrap();
        assert_eq!(live.static_address(&info), None);
        live.identity = source.file_identity();
        assert_eq!(live.static_address(&info), Some(0x1004));
        let stamp = verify(&source, &live, live.offset, None).unwrap();
        live.bytes[0] = 0xcc;
        assert!(verify(&source, &live, live.offset, Some(stamp)).is_err());
        live.bytes[0] = 0x90;
        std::fs::write(&path, [0xcc; 256]).unwrap();
        assert!(verify(&source, &live, live.offset, Some(stamp)).is_err());
        info.sections.push(info.sections[0].clone());
        assert_eq!(live.static_address(&info), None);
        info.sections.pop();
        info.sections[0].file_size = 5;
        live.bytes.push(0x90);
        assert_eq!(live.static_address(&info), None);
    }
}
