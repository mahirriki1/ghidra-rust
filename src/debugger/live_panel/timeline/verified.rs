//! One cancellable verification job at a time. Build the count differences
//! off the GUI thread, retaining only bounded rows and exact stop locations.
use super::{Binding, Program, Trace, Ui, theme};
use crate::{
    debugger::trace::coverage::{self, Coverage},
    headless::CancellationToken,
};
use eframe::egui;
use std::{
    collections::BTreeMap,
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

#[derive(Default, Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Metric {
    #[default]
    Instructions,
    Blocks,
    Branches,
    Functions,
}

struct Counts {
    address: u64,
    second: Option<u64>,
    count: u64,
    baseline: u64,
}

fn merge<K: Ord + Copy>(
    primary: &BTreeMap<K, u64>,
    baseline: Option<&BTreeMap<K, u64>>,
    keys: impl Fn(K) -> (u64, Option<u64>),
) -> Vec<Counts> {
    let mut both = BTreeMap::new();
    for (&k, &n) in primary {
        both.insert(k, (n, 0));
    }
    for (&k, &n) in baseline.into_iter().flatten() {
        both.entry(k).or_default().1 = n;
    }
    let mut rows: Vec<_> = both
        .into_iter()
        .map(|(key, (count, baseline))| {
            let (address, second) = keys(key);
            Counts {
                address,
                second,
                count,
                baseline,
            }
        })
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse((r.count, r.baseline)));
    rows
}

struct Results {
    generation: u64,
    listing: String,
    recorded_blocks: crate::graph::BlockCounts,
    locations: Vec<Option<(u64, u64)>>,
    block_at: Vec<Option<u64>>,
    branch_to: Vec<Option<u64>>,
    matched: usize,
    compared: Option<usize>,
    limited: bool,
    instructions: Vec<Counts>,
    blocks: Vec<Counts>,
    branches: Vec<Counts>,
    functions: Vec<Counts>,
}

impl Results {
    fn build(
        generation: u64,
        listing: &str,
        current: Coverage,
        baseline: Option<Coverage>,
    ) -> Self {
        let old = baseline.as_ref();
        let single = |pc| (pc, None);
        let pair = |(first, second)| (first, Some(second));
        Self {
            generation,
            listing: listing.to_owned(),
            locations: current.locations,
            block_at: current.block_at,
            branch_to: current.branch_to,
            matched: current.matched,
            compared: old.map(|c| c.matched),
            limited: current.limited || old.is_some_and(|c| c.limited),
            instructions: merge(&current.instructions, old.map(|c| &c.instructions), single),
            blocks: merge(&current.blocks, old.map(|c| &c.blocks), pair),
            recorded_blocks: Arc::new(current.blocks),
            branches: merge(&current.branches, old.map(|c| &c.branches), pair),
            functions: merge(&current.functions, old.map(|c| &c.functions), single),
        }
    }

    fn matches_row(&self, index: usize, row: &Counts, metric: Metric) -> bool {
        let Some((owner, pc)) = self.locations[index] else {
            return false;
        };
        match metric {
            Metric::Instructions => pc == row.address,
            Metric::Functions => owner == row.address,
            Metric::Blocks => owner == row.address && self.block_at[index] == row.second,
            Metric::Branches => pc == row.address && self.branch_to[index] == row.second,
        }
    }

    fn next_sample(&self, selected: usize, row: &Counts, metric: Metric) -> Option<usize> {
        // A repeated click visits the next occurrence in trace order. A row
        // observed only in the baseline cannot create a primary selection.
        (selected + 1..self.locations.len())
            .chain(0..=selected)
            .find(|&index| self.matches_row(index, row, metric))
    }
}

struct Pending {
    binding: Binding,
    cancel: CancellationToken,
    rx: mpsc::Receiver<Result<Results, String>>,
    thread: thread::JoinHandle<()>,
}

#[derive(Default)]
pub(super) struct Verification {
    pub requested: bool,
    pending: Option<Pending>,
    result: Option<Results>,
    error: Option<String>,
    metric: Metric,
}

impl Drop for Verification {
    fn drop(&mut self) {
        // Only the application's shutdown path drops this controller. Keep
        // the extracted binary lease alive through worker termination.
        if let Some(job) = self.pending.take() {
            job.cancel.cancel();
            let _ = job.thread.join();
        }
    }
}

impl Verification {
    fn current(&self, generation: u64, listing: &str) -> Option<&Results> {
        self.result
            .as_ref()
            .filter(|r| r.generation == generation && r.listing == listing)
    }

    pub fn recorded_blocks(
        &self,
        generation: u64,
        listing: &str,
    ) -> Option<crate::graph::BlockCounts> {
        self.current(generation, listing)
            .map(|r| r.recorded_blocks.clone())
    }

    pub fn matches(&self, generation: u64, listing: &str) -> bool {
        self.current(generation, listing).is_some()
    }

    pub fn invalidate(&mut self) {
        self.cancel();
        self.error = None;
        self.result = None;
    }

    pub(super) fn busy(&self) -> bool {
        self.requested || self.pending.is_some()
    }

    pub fn cancel(&mut self) {
        self.requested = false;
        if let Some(job) = &self.pending {
            job.cancel.cancel();
        }
    }

    pub fn poll(&mut self, ctx: &egui::Context, binding: Binding, listing: &str) {
        if self.result.is_some() && !self.matches(binding.generation, listing) {
            self.result = None;
            ctx.request_repaint();
        }
        let Some(job) = &self.pending else { return };
        if job.binding != binding && !job.cancel.is_cancelled() {
            job.cancel.cancel();
            self.error = Some("Analysis selection or image changed. Verify again.".into());
        }
        let result = match job.rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(125));
                return;
            }
            Err(mpsc::TryRecvError::Disconnected) => Err("Coverage analysis interrupted".into()),
        };
        if !job.cancel.is_cancelled() && job.binding == binding {
            match result {
                Ok(results) if results.listing == listing => {
                    self.error = None;
                    self.result = Some(results);
                }
                Ok(_) => self.error = Some("The listing changed. Verify again.".into()),
                Err(error) => self.error = Some(error),
            }
        }
        self.pending = None;
        // The desktop polls after drawing the timeline and graph. The worker
        // woke this frame, so draw one more to replace the pending state.
        ctx.request_repaint();
    }

    pub fn start(
        &mut self,
        ctx: &egui::Context,
        binding: Binding,
        trace: Arc<Trace>,
        other: Option<Arc<Trace>>,
        program: Program<'_>,
    ) {
        self.requested = false;
        if self.pending.is_some() {
            return;
        }
        ctx.request_repaint();
        self.error = None;
        self.result = None;
        let Some(source) = program
            .source
            .filter(|s| s.ensure_bound(&trace.header.sha256).is_ok())
            .cloned()
        else {
            self.error = Some(
                "Open the exact recorded binary for static analysis, then verify again.".into(),
            );
            return;
        };
        let lease = program.lease.cloned();
        let listing =
            coverage::Listing::snapshot(program.definitions, program.types, &trace.header.sha256);
        let wake = ctx.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        let cancel = CancellationToken::default();
        let token = cancel.clone();
        match thread::Builder::new()
            .name("trace-coverage".into())
            .spawn(move || {
                let result = std::env::current_exe()
                    .map_err(|e| e.to_string())
                    .and_then(|exe| {
                        coverage::verify(
                            &trace,
                            other.as_deref(),
                            &source,
                            lease,
                            &token,
                            &exe,
                            &listing,
                        )
                    })
                    .map(|(a, b)| {
                        Results::build(binding.generation, listing.definitions.digest(), a, b)
                    });
                let _ = tx.send(result);
                wake.request_repaint();
            }) {
            Ok(thread) => {
                self.pending = Some(Pending {
                    binding,
                    cancel,
                    rx,
                    thread,
                })
            }
            Err(e) => self.error = Some(format!("Cannot start coverage analysis. {e}")),
        }
    }

    pub fn location(&self, index: usize) -> Option<(u64, u64)> {
        self.result
            .as_ref()?
            .locations
            .get(index)
            .copied()
            .flatten()
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        trace: &Trace,
        other: Option<(&Trace, &str)>,
        selected: &mut usize,
        jump: &mut Option<(u64, u64)>,
    ) {
        ui.horizontal_wrapped(|ui| {
            if self.pending.is_some() {
                ui.spinner();
                ui.label("Verifying instruction bytes and graphs…");
                if ui.button("Cancel").clicked() {
                    self.cancel();
                }
            } else if ui
                .button(if other.is_some() { "Verify both" } else { "Verify coverage" })
                .on_hover_text("Check the open binary's SHA-256 and a fresh worker analysis.")
                .clicked()
            {
                self.requested = true;
            }
            if let Some(result) = &self.result {
                ui.label(format!("Matched stops {} / {}", result.matched, trace.stops.len()))
                    .on_hover_text("Only sampled stops with matching static instruction bytes count.\nThe trace cannot prove execution or reveal activity between stops.");
                if let (Some(n), Some((trace, label))) = (result.compared, other) {
                    ui.weak(format!("Baseline {n} / {}", trace.stops.len())).on_hover_text(label);
                }
                if result.limited {
                    ui.colored_label(theme::WARNING, "Partial graphs")
                        .on_hover_text("Some graphs are missing, omitted or have warnings.");
                }
                if let Some((owner, pc)) = self.location(*selected) {
                    if ui.small_button(format!("Static {pc:#x}")).clicked() {
                        *jump = Some((owner, pc));
                    }
                } else {
                    ui.weak("Selected stop unmatched");
                }
            }
        });
        if let Some(error) = &self.error {
            ui.colored_label(theme::WARNING, error);
        }
        let Some(result) = &self.result else {
            ui.weak("Open the recorded executable and verify it to count matching stop samples. Continuous execution between pauses is unknown.");
            return;
        };
        ui.horizontal_wrapped(|ui| {
            for (m, label) in [
                (Metric::Instructions, "Instructions"),
                (Metric::Blocks, "Blocks"),
                (Metric::Branches, "Branches"),
                (Metric::Functions, "Functions"),
            ] {
                theme::tab(ui, &mut self.metric, m, label);
            }
        });
        let (rows, label) = match self.metric {
            Metric::Instructions => (&result.instructions, "Instruction"),
            Metric::Blocks => (&result.blocks, "Function / block"),
            Metric::Branches => (&result.branches, "Source → target · single-step edges"),
            Metric::Functions => (&result.functions, "Function"),
        };
        let paired = result.compared.is_some();
        if rows.is_empty() {
            ui.weak(if self.metric == Metric::Branches {
                "No single-step transitions matched a control-flow edge."
            } else {
                "No verified observations in this view."
            });
            return;
        }
        let metric = self.metric;
        let key_width = if rows[0].second.is_some() { 332. } else { 164. };
        let width = key_width + if paired { 235. } else { 75. };
        let (header, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), theme::ROW_HEIGHT),
            egui::Sense::hover(),
        );
        let (clicked, output) = theme::rows(
            ui,
            ("coverage-counts", metric),
            rows.len(),
            theme::ROW_HEIGHT,
            width,
            None,
            |ui, i, rect| {
                let r = &rows[i];
                let active = result.matches_row(*selected, r, metric);
                let key = match r.second {
                    Some(b) if metric == Metric::Branches => format!("{:#x} → {b:#x}", r.address),
                    Some(b) => format!("{:#x} / {b:#x}", r.address),
                    None => format!("{:#x}", r.address),
                };
                let clickable = r.count > 0;
                let response = if clickable {
                    theme::row_response(ui, ui.scope_id().with((metric, i)), rect, active, false)
                        .on_hover_text(
                            "Select the next matching stop and its verified static instruction",
                        )
                } else {
                    ui.interact(rect, ui.scope_id().with((metric, i)), egui::Sense::hover())
                        .on_hover_text("Only observed in the baseline")
                };
                super::details::cell(
                    ui,
                    rect,
                    0.,
                    key_width,
                    key,
                    if clickable { theme::BLUE } else { theme::MUTED },
                );
                super::details::cell(ui, rect, key_width, 64., r.count.to_string(), theme::TEXT);
                if paired {
                    super::details::cell(
                        ui,
                        rect,
                        key_width + 75.,
                        84.,
                        r.baseline.to_string(),
                        theme::MUTED,
                    );
                    let change = r.count as i64 - r.baseline as i64;
                    let color = if change == 0 {
                        theme::MUTED
                    } else {
                        theme::ACCENT
                    };
                    super::details::cell(
                        ui,
                        rect,
                        key_width + 159.,
                        76.,
                        if change == 0 {
                            "0".into()
                        } else {
                            format!("{change:+}")
                        },
                        color,
                    );
                }
                response.clicked().then_some(i)
            },
        );
        let units = if metric == Metric::Branches {
            "Steps"
        } else {
            "Stops"
        };
        let columns = [
            (label, 0.),
            (units, key_width),
            ("Baseline", key_width + 75.),
            ("Change", key_width + 159.),
        ];
        theme::paint_column_header(
            ui,
            header,
            &columns[..if paired { 4 } else { 2 }],
            output.state.clamped_offset().x,
        );
        if let Some(i) = clicked
            && let Some(index) = result.next_sample(*selected, &rows[i], metric)
        {
            *selected = index;
            *jump = result.locations[index];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_jumps_follow_observations_and_never_invent_baseline_stops() {
        let current = Coverage {
            locations: vec![Some((10, 12)), None, Some((10, 12)), Some((10, 14))],
            block_at: vec![Some(10), None, Some(10), Some(14)],
            branch_to: vec![None, None, Some(14), None],
            instructions: [(12, 2), (14, 1)].into(),
            blocks: [((10, 10), 2), ((10, 14), 1)].into(),
            branches: [((12, 14), 1)].into(),
            functions: [(10, 3)].into(),
            matched: 3,
            ..Default::default()
        };
        let baseline = Coverage {
            instructions: [(12, 1), (21, 2)].into(),
            blocks: [((20, 21), 2)].into(),
            matched: 3,
            ..Default::default()
        };
        let report = Results::build(1, "", current, Some(baseline));
        let frequent = &report.instructions[0];
        assert_eq!((frequent.count, frequent.baseline), (2, 1));
        assert_eq!(
            report.next_sample(0, frequent, Metric::Instructions),
            Some(2)
        );
        assert_eq!(
            report.next_sample(2, frequent, Metric::Instructions),
            Some(0)
        );
        let old = report
            .instructions
            .iter()
            .find(|r| r.address == 21)
            .unwrap();
        assert_eq!(report.next_sample(2, old, Metric::Instructions), None);
        assert_eq!(
            report.next_sample(3, &report.branches[0], Metric::Branches),
            Some(2)
        );
        assert_eq!(
            report.next_sample(0, &report.blocks[0], Metric::Blocks),
            Some(2)
        );
        assert_eq!(
            report.next_sample(2, &report.functions[0], Metric::Functions),
            Some(3)
        );
        assert!(!report.recorded_blocks.contains_key(&(20, 21)));
    }

    #[test]
    fn completed_jobs_refresh_the_idle_view_and_reject_stale_results() {
        let ctx = egui::Context::default();
        let initial = Binding {
            generation: 4,
            selection: 2,
            revision: 1,
            session: 7,
        };
        let ready = || {
            let (tx, rx) = mpsc::sync_channel(1);
            tx.send(Ok(Results::build(
                initial.generation,
                "original",
                Coverage::default(),
                None,
            )))
            .unwrap();
            Verification {
                pending: Some(Pending {
                    binding: initial,
                    cancel: CancellationToken::default(),
                    rx,
                    thread: std::thread::spawn(|| {}),
                }),
                requested: false,
                result: None,
                error: None,
                metric: Metric::Instructions,
            }
        };
        for binding in [
            Binding {
                generation: 5,
                ..initial
            },
            Binding {
                selection: 3,
                ..initial
            },
            Binding {
                revision: 2,
                ..initial
            },
            Binding {
                session: 8,
                ..initial
            },
        ] {
            let mut job = ready();
            job.poll(&ctx, binding, "original");
            assert!(job.result.is_none() && job.pending.is_none());
        }
        let mut cancelled = ready();
        cancelled.invalidate();
        cancelled.poll(&ctx, initial, "original");
        assert!(cancelled.result.is_none());
        // Drain egui's startup frames. A background wake may be the last
        // input the desktop receives while the user reads another tab.
        for _ in 0..3 {
            let mut output = ctx.run_ui(egui::RawInput::default(), |_| {});
            output.textures_delta.clear();
        }
        assert!(!ctx.has_requested_repaint());
        let mut job = ready();
        job.poll(&ctx, initial, "original");
        assert!(job.matches(initial.generation, "original"));
        assert!(ctx.has_requested_repaint());
        assert!(job.recorded_blocks(5, "original").is_none());
        assert!(job.recorded_blocks(4, "edited").is_none());
        assert!(!job.matches(4, "edited"));
        let mut edited = ready();
        edited.poll(&ctx, initial, "edited");
        assert!(edited.result.is_none(), "stale reply must not publish");
        edited = ready();
        edited.poll(&ctx, initial, "original");
        edited.poll(&ctx, initial, "edited");
        assert!(edited.result.is_none(), "completed coverage must expire");
        job.poll(
            &ctx,
            Binding {
                generation: 5,
                ..initial
            },
            "original",
        );
        assert!(job.result.is_none());
    }
}
