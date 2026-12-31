//! A newly installed listing and its memory assignments are one transaction.
//! Keep the Open reply private until the worker has accepted the candidate.
//! The regular Open path still verifies retained file identity before adoption.
use super::{DesktopApp, Pending, Request, Response, State};
use crate::app::{next_sync_batch, replay_addresses};
use crate::listing_edits::Decoded;
use crate::type_replay::Replay;
use std::collections::VecDeque;

type Opened = (Pending, Response, Decoded);

pub(super) struct TypeCheck {
    opened: Opened,
    functions: VecDeque<u64>,
    types: Replay,
}

impl TypeCheck {
    fn accept(
        &mut self,
        request: &Request,
        reply: Response,
    ) -> Result<Option<Vec<String>>, String> {
        match (request, reply) {
            (Request::SyncFunctions { .. }, Response::FunctionsSynced) => Ok(None),
            (Request::SyncTypes { .. }, reply) if self.functions.is_empty() => {
                self.types.accept(reply)
            }
            _ => Err("Unexpected acknowledgement while checking listing types".into()),
        }
    }
}

impl State {
    pub(in crate::app) fn checking_types(&self) -> bool {
        self.checking.is_some()
    }
}

impl DesktopApp {
    pub(in crate::app) fn verify_listing_open(
        &mut self,
        pending: Pending,
        response: Response,
    ) -> Option<Opened> {
        let mut check = if let Some(mut active) = self.listing_edit.checking.take() {
            match active.accept(&pending.request, response) {
                Ok(Some(warnings)) => {
                    self.listing_edit.warnings = warnings;
                    return Some(active.opened);
                }
                Ok(None) => active,
                Err(message) => {
                    self.stop_worker();
                    self.listing_error(message);
                    return None;
                }
            }
        } else {
            let opened = self.decode_listing_open(pending, response)?;
            let (Some(install), Response::Opened { info, .. }) =
                (&self.listing_edit.installing, &opened.1)
            else {
                return Some(opened);
            };
            let signatures = self
                .session
                .as_ref()
                .map_or(&[][..], |s| s.signatures.as_slice());
            let Some(types) = Replay::new(&install.prepared.types, &info.sha256, signatures) else {
                return Some(opened);
            };
            if self
                .info
                .as_ref()
                .is_none_or(|prior| !crate::project::same_image(prior, info))
            {
                self.stop_worker();
                self.listing_error("The opened image differs from the listing's verified binary");
                return None;
            }
            let functions = replay_addresses(&info.functions, &install.prepared.functions);
            Box::new(TypeCheck {
                opened,
                functions,
                types,
            })
        };
        let Some(install) = self
            .listing_edit
            .installing
            .as_ref()
            .filter(|_| self.opening.is_some() && self.listing_install_current())
        else {
            self.stop_worker();
            self.listing_error("Listing context changed during type verification");
            return None;
        };
        let functions = next_sync_batch(&mut check.functions, &install.prepared.functions);
        let request = if functions.is_empty() {
            check.types.request()
        } else {
            Request::SyncFunctions { functions }
        };
        self.listing_edit.checking = Some(check);
        self.send_direct(request);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{
        listing_commands::{Binding, Installation},
        tests::keyboard_app,
    };
    use crate::listing_edits::{Change, Span};
    use crate::type_store::BuiltinId;
    use std::time::Instant;

    #[test]
    fn wrong_type_digest_cannot_publish_the_pending_listing_or_consume_history() {
        let mut app = keyboard_app();
        let info = app.info.clone().unwrap();
        let prepared = app
            .definitions
            .prepare(
                info.clone(),
                app.types.clone(),
                Change::Data {
                    span: Span::new(0x1080, 4).unwrap(),
                    element: BuiltinId::UInt32,
                },
                &[],
                std::iter::empty(),
                None,
            )
            .unwrap();
        let types = Replay::new(&prepared.types, &info.sha256, &[]).unwrap();
        let request = types.request();
        let Request::SyncTypes { total, .. } = request else {
            unreachable!()
        };
        let reply = Response::TypesSynced {
            binary_sha256: info.sha256.clone(),
            context: "0".repeat(64),
            received: total,
            warnings: vec![],
        };
        let pending = Pending::new(
            1,
            Request::Open {
                loader: Default::default(),
                path: info.path.clone(),
                debug: Default::default(),
            },
            Instant::now(),
            app.request_origin(),
            None,
        );
        app.listing_edit.installing = Some(Box::new(Installation {
            binding: Binding::for_edit(&app),
            prepared,
        }));
        app.listing_edit.checking = Some(Box::new(TypeCheck {
            opened: (
                pending,
                Response::Opened {
                    debug: None,
                    symbols: None,
                    macho_legacy: None,
                    info,
                },
                Default::default(),
            ),
            functions: VecDeque::new(),
            types,
        }));
        let pending = Pending::new(2, request, Instant::now(), app.request_origin(), None);
        app.receive(pending, reply, &eframe::egui::Context::default());
        assert!(app.status.contains("acknowledgement"));
        assert!(!app.listing_edit.busy() && !app.listing_edit.checking_types());
        assert!(app.definitions.is_empty() && app.undo.is_empty() && app.redo.is_empty());
        assert!(app.types.store().memory_types().is_empty());
    }
}
