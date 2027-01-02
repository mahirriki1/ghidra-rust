//! A standalone panel can host other tabs. Membership is flat, so presets
//! have a fixed bound, contain no cycles and never need recursive rendering.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Tabs {
    order: [Tab; Tab::ALL.len()],
    with: [Option<Tab>; Tab::ALL.len()],
}

impl Default for Tabs {
    fn default() -> Self {
        Self {
            order: Tab::ALL,
            with: [None; Tab::ALL.len()],
        }
    }
}

impl Tabs {
    pub(super) fn classic(&self) -> bool {
        *self == Self::default()
    }

    pub(super) fn host(&self, tab: Tab) -> Option<Tab> {
        self.with[tab as usize]
    }

    pub(super) fn detach(&mut self, tab: Tab, dissolve: bool) {
        self.with[tab as usize] = None;
        if dissolve {
            for host in &mut self.with {
                if *host == Some(tab) {
                    *host = None;
                }
            }
        }
    }

    pub(super) fn valid(&self, panels: &Panels) -> bool {
        let mut ordered = self.order;
        ordered.sort_unstable_by_key(|tab| *tab as u8);
        ordered == Tab::ALL
            && Tab::ALL.into_iter().all(|member| {
                self.host(member).is_none_or(|host| {
                    panels.0[member as usize].is_none() && panels.0[host as usize].is_some()
                })
            })
    }
}

impl Layout {
    pub(super) fn in_default_group(&self, pane: DockPane) -> bool {
        self.dock(pane).is_none()
            && !matches!(pane, DockPane::Tab(t) if self.tabs.host(t).is_some())
    }

    fn can_join(&self, tab: Tab, host: Tab) -> bool {
        tab != host && self.tabs.host(tab) != Some(host) && self.panels.0[host as usize].is_some()
    }

    pub(super) fn join(&mut self, tab: Tab, host: Tab) {
        if !self.can_join(tab, host) {
            return;
        }
        // Moving a stack's original panel brings its members along.
        for existing in &mut self.tabs.with {
            if *existing == Some(tab) {
                *existing = Some(host);
            }
        }
        self.panels.0[tab as usize] = None;
        self.tabs.with[tab as usize] = Some(host);
    }

    // The saved host is a stable layout key even when its tool is closed or removed.
    pub(super) fn stack_label(&self, host: Tab, app: &DesktopApp) -> Option<Tab> {
        std::iter::once(host)
            .chain(
                self.tabs
                    .order
                    .into_iter()
                    .filter(|&tab| self.tabs.host(tab) == Some(host)),
            )
            .find(|&tab| app.tab_visible(tab))
    }

    pub(super) fn arrange_tabs(&mut self, ui: &mut egui::Ui, app: &DesktopApp) {
        let enabled = |tab| app.tab_enabled(tab);
        ui.weak("Dock or detach a panel first. Use Arrange to stack other tabs with it or change tab order.");
        for (index, tab) in self.tabs.order.into_iter().enumerate() {
            if !enabled(tab) {
                continue;
            }
            ui.push_id(tab.title(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(tab.title());
                    ui.menu_button("Arrange", |ui| {
                        for (label, other) in [
                            (
                                "Move earlier",
                                (0..index).rev().find(|&i| enabled(self.tabs.order[i])),
                            ),
                            (
                                "Move later",
                                (index + 1..Tab::ALL.len()).find(|&i| enabled(self.tabs.order[i])),
                            ),
                        ] {
                            if let Some(other) = other
                                && ui.button(label).clicked()
                            {
                                self.tabs.order.swap(index, other);
                                ui.close();
                            }
                        }
                        for host in self.tabs.order {
                            if self.can_join(tab, host)
                                && let Some(label) = self
                                    .stack_label(host, app)
                                    .or_else(|| enabled(host).then_some(host))
                                && ui.button(format!("Join {}", label.title())).clicked()
                            {
                                self.join(tab, host);
                                ui.close();
                            }
                        }
                    });
                    if let Some(host) = self.tabs.host(tab) {
                        match self.stack_label(host, app) {
                            Some(label) if label == host => {
                                ui.strong(format!("With {}", label.title()))
                            }
                            Some(label) => ui.strong(format!("In {} stack", label.title())),
                            None => ui.strong("Stacked"),
                        };
                    }
                    placement(ui, DockPane::Tab(tab), self);
                });
            });
        }
    }
}

impl Docks {
    pub(in crate::app) fn tab_order(&self) -> [Tab; Tab::ALL.len()] {
        self.current.tabs.order
    }

    pub(in crate::app) fn note_header(&mut self, host: Tab, rect: egui::Rect) {
        self.headers[host as usize] = rect.is_positive().then_some(rect);
    }

    pub(super) fn stack_target(
        &self,
        tab: Tab,
        pointer: Option<egui::Pos2>,
    ) -> Option<(Tab, egui::Rect)> {
        let pointer = pointer?;
        Tab::ALL.into_iter().find_map(|host| {
            let rect = self.headers[host as usize]?;
            (rect.contains(pointer) && self.current.can_join(tab, host)).then_some((host, rect))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attached_groups_follow_their_dock_and_reject_dangling_or_circular_membership() {
        let mut presets = Layouts::default();
        let layout = &mut presets.active;
        let pane = DockPane::Tab;
        layout.place(pane(Tab::Graph), Some(Dock::Floating));
        layout.join(Tab::Strings, Tab::Graph);
        layout.join(Tab::References, Tab::Graph);
        layout.place(pane(Tab::Hex), Some(Dock::Bottom));
        layout.join(Tab::Graph, Tab::Hex);
        layout.tabs.order.swap(0, 4);
        assert!(layout.valid());
        presets.remember("Views").unwrap();
        let saved = serde_json::to_vec(&presets).unwrap();
        let loaded: Layouts = serde_json::from_slice(&saved).unwrap();
        loaded.validate().unwrap();
        let mut docks = Docks::default();
        docks.restore(&loaded);
        assert_eq!(docks.tab_order()[0], Tab::Decode);
        for tab in [Tab::Strings, Tab::Graph, Tab::References, Tab::Hex] {
            assert_eq!(docks.host(tab), Some(pane(Tab::Hex)));
        }
        docks.current.place(pane(Tab::Strings), Some(Dock::Right));
        docks.current.place(pane(Tab::Hex), None);
        assert_eq!(docks.host(Tab::Strings), Some(pane(Tab::Strings)));
        assert_eq!(docks.host(Tab::Graph), None);
        assert!(docks.current.valid());

        let mut bad = loaded.clone();
        bad.active.tabs.order[1] = bad.active.tabs.order[0];
        assert!(bad.validate().is_err());
        let mut bad = loaded.clone();
        bad.active.tabs.with[Tab::Strings as usize] = Some(Tab::Listing);
        assert!(bad.validate().is_err());
        let mut bad = loaded;
        bad.active.tabs.with[Tab::Hex as usize] = Some(Tab::Strings);
        assert!(bad.validate().is_err());
    }
}
