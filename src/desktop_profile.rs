//! Only the synchronous Glow scopes we can join to the native benchmark.
//! No formatted function name, application data or GL command is recorded.
use profiling::tracing::{
    self, Event, Metadata, Subscriber, field,
    span::{Attributes, Id, Record},
};
use std::cell::RefCell;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

pub fn subscribe() -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(DesktopTimings(AtomicU64::new(1)))
}

struct DesktopTimings(AtomicU64);

thread_local! {
    // The subscriber is installed on the event-loop thread only. The
    // profiling macros create synchronous scopes, each owned by its caller.
    static ACTIVE: RefCell<Vec<(Id, ghidra_rust::performance::Span)>> = const { RefCell::new(Vec::new()) };
}

#[derive(Default)]
struct Function(Option<&'static str>);

impl field::Visit for Function {
    fn record_debug(&mut self, field: &field::Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            // profiling::function_scope! names the span "function_scope"
            // and supplies the enclosing Rust function as its message.
            let name = format!("{value:?}");
            if name.ends_with("::run_ui_and_paint") {
                self.0 = Some("render_frame");
            } else if name.ends_with("::paint_and_update_textures") {
                self.0 = Some("render_paint");
            }
        }
    }
}

impl Subscriber for DesktopTimings {
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        meta.is_span()
            && matches!(
                (meta.target(), meta.name()),
                (
                    "eframe::native::glow_integration",
                    "swap_buffers" | "function_scope"
                ) | ("eframe::native::winit_integration", "minimized_sleep")
                    | ("egui::context", "tessellator::tessellate_shapes")
                    | ("egui_glow::painter", "function_scope")
            )
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        let id = Id::from_u64(self.0.fetch_add(1, Ordering::Relaxed));
        let phase = match attrs.metadata().name() {
            "swap_buffers" => Some("render_swap"),
            "minimized_sleep" => Some("render_hidden"),
            "tessellator::tessellate_shapes" => Some("render_tessellate"),
            _ => {
                let mut function = Function::default();
                attrs.record(&mut function);
                function.0
            }
        };
        if let Some(phase) = phase {
            ACTIVE.with_borrow_mut(|active| {
                active.push((id.clone(), ghidra_rust::performance::span(phase)));
            });
        }
        id
    }

    fn try_close(&self, id: Id) -> bool {
        ACTIVE.with_borrow_mut(|active| {
            if let Some(i) = active.iter().rposition(|(open, _)| *open == id) {
                active.swap_remove(i);
            }
        });
        true
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}
