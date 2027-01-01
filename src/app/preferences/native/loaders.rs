//! Opt-in UI test for explicit loader choices. Use the same isolated
//! viewport, real worker, asynchronous chooser and save jobs as the palette
//! check. No operating system input or execution of any selected image.
use super::*;
use crate::app::tests::pointer_events;
use crate::loader::Loader;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Case {
    Thumb,
    Intel,
    Apple,
    Class,
    Library,
}

impl Case {
    fn input(self) -> &'static str {
        match self {
            Self::Thumb => "thumb.bin",
            Self::Intel | Self::Apple => "fat.macho",
            Self::Class => "Readings.class",
            Self::Library => "Readings.dll",
        }
    }

    fn project(self) -> &'static str {
        if self == Self::Thumb {
            "flash.grproj"
        } else {
            "apple.grproj"
        }
    }

    fn entry(self) -> u64 {
        match self {
            Self::Thumb => 0x8000,
            Self::Intel => 0x1000002a0,
            Self::Apple => 0x1000002ac,
            _ => unreachable!(),
        }
    }

    fn matches(self, info: &BinaryInfo) -> bool {
        let correct = match (self, &info.loader) {
            (
                Self::Thumb,
                Loader::Raw {
                    architecture,
                    regions,
                    ..
                },
            ) => architecture == "armhf" && regions.len() == 2 && regions[1].address == 0x20000000,
            (Self::Intel, Loader::MachSlice { index: 0, .. }) => info.architecture == "x86-64",
            (Self::Apple, Loader::MachSlice { index: 1, .. }) => info.architecture == "AArch64",
            _ => false,
        };
        correct && info.entry == self.entry()
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Stage {
    Start(Case),
    Configure(Case),
    Select(Case),
    Confirm(Case),
    Read(Case),
    Cases(Case),
    Catch(Case),
    Navigate(Case),
    Check(Case),
    Graph(Case),
    Save(Case),
    Close(Case),
    Restore(Case),
    CheckRestore(Case),
}

impl Stage {
    pub(super) fn chooser(self) -> Result<(FileDialogKind, &'static str), String> {
        match self {
            Self::Configure(case) => Ok((FileDialogKind::OpenBinary, case.input())),
            Self::Save(case) => Ok((FileDialogKind::SaveProject, case.project())),
            Self::Restore(Case::Apple) => {
                Ok((FileDialogKind::LocateProjectBinary, Case::Apple.input()))
            }
            _ => Err(format!("Unexpected loader chooser during {self:?}")),
        }
    }
}

impl Run {
    pub(super) fn loader_stage(
        &mut self,
        stage: Stage,
        ctx: &egui::Context,
    ) -> Result<Step, String> {
        use Case::*;
        use Stage::*;
        let next = match stage {
            Start(case) => {
                self.app.choose_loader_input(ctx);
                Configure(case)
            }
            Configure(case) => {
                let Some(dialog) = self.app.loader_dialog.as_mut() else {
                    return Ok(Step::Loader(stage));
                };
                if case == Thumb {
                    dialog.configure_thumb_fixture();
                }
                Select(case)
            }
            Select(case) => {
                let label = match case {
                    Thumb => None,
                    Intel => Some("#0   x86-64"),
                    Apple => Some("#1   arm64"),
                    Class => Some("00000003   Readings.total"),
                    Library => Some("06000002   Sensors.Readings.Total"),
                };
                if let Some(label) = label {
                    self.events
                        .extend(pointer_events(docking::starts_with(ctx, label)?));
                }
                Confirm(case)
            }
            Confirm(case) => {
                let dialog = self
                    .app
                    .loader_dialog
                    .as_ref()
                    .ok_or("Missing loader modal")?;
                let wanted = match case {
                    Thumb | Intel => 0,
                    Apple | Library => 1,
                    Class => 2,
                };
                if dialog.fixture_index() != wanted {
                    return Err("Loader row selection was lost".into());
                }
                if matches!(case, Class | Library) {
                    Read(case)
                } else {
                    self.events
                        .extend(pointer_events(docking::label(ctx, "Open image")?));
                    Navigate(case)
                }
            }
            Read(case) => {
                let prefix = if case == Class {
                    "0005   invokestatic"
                } else {
                    "0006   call"
                };
                docking::starts_with(ctx, prefix)?;
                let classify = if case == Class {
                    "00000004   Readings.classify"
                } else {
                    "06000003   Sensors.Readings.Classify"
                };
                self.events
                    .extend(pointer_events(docking::starts_with(ctx, classify)?));
                Cases(case)
            }
            Cases(case) => {
                let ratio = if case == Class {
                    docking::label(ctx, "       default → 002d")?;
                    docking::label(ctx, "       case 2 → 0024")?;
                    "00000005   Readings.ratio"
                } else {
                    docking::label(ctx, "       case 0 → 001c")?;
                    "06000004   Sensors.Readings.Ratio"
                };
                self.events
                    .extend(pointer_events(docking::starts_with(ctx, ratio)?));
                Catch(case)
            }
            Catch(case) => {
                docking::starts_with(
                    ctx,
                    if case == Class {
                        "try [0000, 0004)  catch "
                    } else {
                        "try [0000, 0007)  catch "
                    },
                )?;
                self.events
                    .extend(pointer_events(docking::label(ctx, "Close")?));
                Close(case)
            }
            Navigate(case) => {
                if self.app.loader_dialog.is_some() {
                    return Err("Open image left the modal open".into());
                }
                let info = self
                    .app
                    .info
                    .as_ref()
                    .ok_or("No image after applying loader")?;
                if !case.matches(info) || self.app.sidecar_supported() {
                    return Err("Wrong map, slice or JSON capability".into());
                }
                if case == Intel {
                    self.hash.clone_from(&info.sha256);
                }
                if case == Apple && info.sha256 != self.hash {
                    return Err("Slice changed container identity".into());
                }
                self.entry = case.entry();
                self.app.navigate(self.entry, true, ctx);
                Check(case)
            }
            Check(case) => {
                if !self.entry_ready() {
                    return Ok(Step::Loader(stage));
                }
                self.check_mapping_and_pin()?;
                self.tap(Key::Space, Modifiers::NONE);
                Graph(case)
            }
            Graph(case) => {
                if self.app.tab != Tab::Graph {
                    return Err("Graph shortcut failed after loader open".into());
                }
                if case == Intel {
                    Start(Apple)
                } else {
                    self.app.save_annotations(ctx);
                    if self.app.file_job.is_some()
                        || self.app.status != loader_dialog::PROJECT_REQUIRED
                    {
                        return Err("JSON sidecar was offered for an ambiguous layout".into());
                    }
                    self.edit("Image-specific note");
                    self.app.embed_binary = case == Thumb;
                    self.tap(Key::S, Modifiers::CTRL);
                    Save(case)
                }
            }
            Save(case) => {
                if self.app.dirty() || self.app.project_path != Some(self.root.join(case.project()))
                {
                    return Err("Mapped project save failed".into());
                }
                self.tap(Key::W, Modifiers::CTRL);
                Close(case)
            }
            Close(case) => {
                if matches!(case, Class | Library) {
                    if self.app.loader_dialog.is_some()
                        || !self.app.info.as_ref().is_some_and(|i| Apple.matches(i))
                        || self.comment() != Some("Image-specific note")
                    {
                        return Err("Managed inspection changed the active program".into());
                    }
                    if case == Library {
                        return Ok(Step::Done);
                    }
                    Start(Library)
                } else {
                    if self.app.project_path == Some(self.root.join(case.project())) {
                        return Err("Close shortcut did not close the project".into());
                    }
                    if case == Apple && !self.app.info.as_ref().is_some_and(|i| Intel.matches(i)) {
                        return Err("Second slice replaced the first program".into());
                    }
                    self.app
                        .open_program(self.root.join(case.project()), true, ctx);
                    Restore(case)
                }
            }
            Restore(case) => {
                if !self.app.info.as_ref().is_some_and(|i| case.matches(i))
                    || self.comment() != Some("Image-specific note")
                {
                    return Err("Project replay lost loader or annotation".into());
                }
                self.app.navigate(self.entry, true, ctx);
                CheckRestore(case)
            }
            CheckRestore(case) => {
                if !self.entry_ready() {
                    return Ok(Step::Loader(stage));
                }
                self.check_mapping_and_pin()?;
                Start(if case == Thumb { Intel } else { Class })
            }
        };
        Ok(Step::Loader(next))
    }
}

#[test]
#[ignore = "requires native Windows OpenGL, a built worker and the original architecture fixtures"]
fn native_windows_firmware_slices_and_managed_inspection() {
    use object::{Object, ObjectSection};
    crate::app::test_worker().unwrap();
    let generated = PathBuf::from(std::env::var_os("GHIDRA_RUST_TEST_ARCHITECTURES").unwrap());
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let thumb = fs::read(generated.join("thumb.elf")).unwrap();
    let object = object::File::parse(thumb.as_slice()).unwrap();
    let leaf = &object.section_by_name(".text").unwrap().data().unwrap()[..8];
    fs::write(root.join("thumb.bin"), leaf).unwrap();
    let other = ["fat.macho", "Readings.class", "Readings.dll"];
    for name in other {
        fs::copy(generated.join(name), root.join(name)).unwrap();
    }
    run_window(root, Step::Loader(Stage::Start(Case::Thumb)));
    for case in [Case::Thumb, Case::Apple] {
        let file = ProjectData::load(&root.join(case.project())).unwrap();
        assert_eq!(file.binary.is_some(), case == Case::Thumb);
        assert!(case.matches(&file.data.info));
    }
    assert_eq!(fs::read(root.join("thumb.bin")).unwrap(), leaf);
    for name in other {
        assert_eq!(
            fs::read(root.join(name)).unwrap(),
            fs::read(generated.join(name)).unwrap()
        );
    }
}
