//! One immutable, verified type snapshot per analysis worker. Both the
//! ordinary worker and an optional debug peer replay the same bytes before
//! the first analysis. Chunking keeps the existing 60 KiB request budget.
use crate::model::{BinaryInfo, Request, Response};
use crate::signatures::FunctionSignature;
use crate::type_store::{MAX_STORE_BYTES, history::ProjectTypes};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const CHUNK: usize = 42 * 1024;
pub(crate) const WIRE_MAX: usize = CHUNK / 3 * 4;

#[derive(Clone)]
pub(crate) struct Replay {
    image: String,
    digest: String,
    bytes: Arc<[u8]>,
    offset: usize,
}

impl Replay {
    pub(crate) fn new(
        types: &ProjectTypes,
        image: &str,
        signatures: &[FunctionSignature],
    ) -> Option<Self> {
        let (bytes, digest) =
            types.replay(signatures.iter().any(FunctionSignature::uses_project_types))?;
        Some(Self {
            bytes,
            digest,
            image: image.to_owned(),
            offset: 0,
        })
    }

    fn next_offset(&self) -> usize {
        (self.offset + CHUNK).min(self.bytes.len())
    }

    pub(crate) fn request(&self) -> Request {
        Request::SyncTypes {
            binary_sha256: self.image.clone(),
            context: self.digest.clone(),
            offset: self.offset,
            total: self.bytes.len(),
            contents: STANDARD.encode(&self.bytes[self.offset..self.next_offset()]),
        }
    }

    /// Only the last reply may carry installation warnings.
    pub(crate) fn accept(&mut self, response: Response) -> Result<Option<Vec<String>>, String> {
        let Response::TypesSynced {
            binary_sha256,
            context,
            received,
            warnings,
        } = response
        else {
            return Err("Unexpected type synchronization response".into());
        };
        if binary_sha256 != self.image
            || context != self.digest
            || received != self.next_offset()
            || received <= self.offset
            || warnings.len() > crate::semantic::MAX_FUNCTION_RENAMES
            || warnings.iter().any(|w| w.len() > 256)
            || (received < self.bytes.len() && !warnings.is_empty())
        {
            return Err("Project type acknowledgement does not match the active transfer".into());
        }
        self.offset = received;
        Ok((received == self.bytes.len()).then_some(warnings))
    }
}

/// Mutable only until the first installation. Never replace an engine's
/// symbols in place when an assignment changes or is cleared.
#[derive(Default)]
pub(crate) struct Receiver {
    bytes: Vec<u8>,
    total: usize,
    digest: String,
    applied: Option<Arc<crate::decompile::AppliedTypes>>,
    memory: std::collections::BTreeMap<u64, u64>,
    /// Consumed on the one allowed signature install. Discarded when the
    /// first analysis starts for projects that only replay assignments.
    pub(crate) definitions: Option<(ProjectTypes, crate::decompile::TypeCache)>,
}

impl Receiver {
    pub(crate) fn pending(&self) -> bool {
        // Final validation takes the buffer and installing symbols can mutate
        // the engine before failing. Even a direct LoadedProgram caller must
        // discard such an engine instead of analyzing its partial state.
        self.total != 0 && self.applied.is_none()
    }

    pub(crate) fn digest(&self) -> &str {
        if self.applied.is_some() {
            &self.digest
        } else {
            ""
        }
    }

    pub(crate) fn applied(&self) -> Option<Arc<crate::decompile::AppliedTypes>> {
        self.applied.clone()
    }

    pub(crate) fn overlapping_object(&self, span: crate::listing_edits::Span) -> Option<u64> {
        let (&base, &end) = self.memory.range(..span.end).next_back()?;
        (end > span.start).then_some(base)
    }

    pub(crate) fn receive(
        &mut self,
        request: Request,
        info: &BinaryInfo,
        program: &mut ghidra_decompiler::program::Program,
        definitions: &crate::listing_edits::Definitions,
    ) -> Result<Response, String> {
        let Request::SyncTypes {
            binary_sha256,
            context,
            offset,
            total,
            contents,
        } = request
        else {
            return Err("Expected a project type transfer".into());
        };
        if self.applied.is_some()
            || info.sha256 != binary_sha256
            || !crate::search::valid_digest(&context)
            || total == 0
            || total > MAX_STORE_BYTES
            || (offset == 0 && self.total != 0)
            || offset != self.bytes.len()
            || offset >= total
            || contents.len() > WIRE_MAX
            || (offset != 0 && (self.total != total || self.digest != context))
        {
            return Err("Invalid, stale or repeated type transfer".into());
        }
        let bytes = STANDARD
            .decode(contents)
            .map_err(|_| "Malformed project type fragment")?;
        if bytes.len() != CHUNK.min(total - offset) {
            return Err("Invalid project type fragment length".into());
        }
        if offset == 0 {
            self.bytes
                .try_reserve_exact(total)
                .map_err(|_| "Could not allocate the project type transfer")?;
            self.total = total;
            self.digest.clone_from(&context);
        }
        self.bytes.extend_from_slice(&bytes);
        let received = self.bytes.len();
        let mut warnings = Vec::new();
        if received == total {
            let bytes = std::mem::take(&mut self.bytes);
            if format!("{:x}", Sha256::digest(&bytes)) != context {
                return Err("The transferred project types do not match their digest".into());
            }
            let abi = crate::project::type_abi(info)?;
            let types = ProjectTypes::loaded(&bytes, abi)?;
            let store = types.store();
            if !store.has_assignments() && store.is_empty() {
                return Err("Empty project type replay".into());
            }
            store.validate_listing_assignments(&info.architecture, &info.sections, definitions)?;
            let mut memory = std::collections::BTreeMap::new();
            for &base in store.memory_types().keys() {
                let (_, _, size) = store.memory_at(base).ok_or("Missing typed object layout")?;
                memory.insert(base, base + u64::from(size));
            }
            let (applied, cache) = crate::decompile::install_for_replay(program, store, abi)
                .map_err(|error| format!("Could not install project types: {}", error.explain()))?;
            warnings.extend_from_slice(applied.warnings());
            self.memory = memory;
            self.definitions = Some((types, cache));
            self.applied = Some(Arc::new(applied));
        }
        Ok(Response::TypesSynced {
            binary_sha256,
            context,
            received,
            warnings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{SectionInfo, WorkerRequest, WorkerResponse},
        type_store::{Abi, BuiltinId, Kind, Ty, TypeRecord},
    };
    use ghidra_decompiler::program::Program;

    const ABI: Abi = Abi::X64Gcc;

    fn info() -> BinaryInfo {
        BinaryInfo {
            loader: Default::default(),
            architecture: "x86-64".into(),
            format: "ELF".into(),
            path: "fixture".into(),
            entry: 0x1000,
            file_len: 1,
            sha256: "a".repeat(64),
            source_identity: None,
            sections: vec![SectionInfo {
                arm_mode: None,
                address: 0x2000,
                size: 16,
                file_size: 0,
                file_offset: 1,
                executable: false,
                name: ".bss".into(),
            }],
            functions: vec![],
            functions_truncated: false,
            warnings: vec![],
        }
    }

    fn replay(large: bool) -> Replay {
        let mut types = ProjectTypes::default();
        assert!(Replay::new(&types, &info().sha256, &[]).is_none());
        types
            .commit(ABI, |edit| {
                if large {
                    for i in 0..90 {
                        let mut record = TypeRecord::new(
                            &format!("Padding{i}"),
                            Kind::typedef(Ty::builtin(BuiltinId::Int)),
                        );
                        record.comment = "字".repeat(310);
                        edit.insert(record)?;
                    }
                }
                edit.set_memory_type(0x2008, Some(Ty::builtin(BuiltinId::UInt32)))
            })
            .unwrap();
        Replay::new(&types, &info().sha256, &[]).unwrap()
    }

    #[test]
    fn multiple_bounded_frames_install_only_after_the_whole_digest_matches() {
        let info = info();
        let mut engine = Program::from_raw_bytes(vec![0xc3], ABI.language(), 0x1000).unwrap();
        let mut sender = replay(true);
        let mut receiver = Receiver::default();
        let mut frames = 0;
        let first = sender.request();
        loop {
            frames += 1;
            let wire = serde_json::to_vec(&WorkerRequest {
                id: frames,
                request: sender.request(),
            })
            .unwrap();
            assert!(wire.len() < 60 * 1024);
            let request = serde_json::from_slice::<WorkerRequest>(&wire)
                .unwrap()
                .request;
            let reply = receiver
                .receive(request, &info, &mut engine, &Default::default())
                .unwrap();
            let bytes = serde_json::to_vec(&WorkerResponse {
                id: frames,
                response: reply,
            })
            .unwrap();
            crate::bounded::check_reply(&bytes).unwrap();
            let ack = serde_json::from_slice::<WorkerResponse>(&bytes)
                .unwrap()
                .response;
            if let Some(warnings) = sender.accept(ack).unwrap() {
                assert!(warnings.is_empty(), "{warnings:?}");
                break;
            }
            assert!(receiver.pending() && receiver.applied().is_none());
            assert!(
                receiver
                    .receive(first.clone(), &info, &mut engine, &Default::default())
                    .is_err()
            );
        }
        assert!(frames >= 3);
        assert!(!receiver.pending() && receiver.applied().is_some());
        assert_eq!(receiver.digest(), sender.digest);
        assert!(
            receiver
                .receive(first, &info, &mut engine, &Default::default())
                .is_err()
        );
    }

    #[test]
    fn malformed_types_wrong_image_and_changed_sections_never_install() {
        let mut engine = Program::from_raw_bytes(vec![0xc3], ABI.language(), 0x1000).unwrap();
        let sender = replay(false);
        for case in 0..7 {
            let mut info = info();
            let mut request = sender.request();
            let Request::SyncTypes {
                offset,
                contents,
                context,
                total,
                ..
            } = &mut request
            else {
                unreachable!()
            };
            match case {
                0 => info.sha256 = "f".repeat(64),
                1 => info.sections[0].executable = true,
                2 => *offset = 1,
                3 => *total = MAX_STORE_BYTES + 1,
                4 => *context = "0".repeat(64),
                5 => *contents = "%%".into(),
                _ => *total += 1,
            }
            let mut receiver = Receiver::default();
            assert!(
                receiver
                    .receive(request, &info, &mut engine, &Default::default())
                    .is_err()
            );
            assert!(receiver.applied().is_none());
            assert!(receiver.digest().is_empty());
            if matches!(case, 1 | 4) {
                // The final frame was consumed before validation failed.
                assert!(receiver.pending());
                assert!(
                    receiver
                        .receive(sender.request(), &info, &mut engine, &Default::default())
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn only_the_exact_expected_acknowledgement_advances_the_offset() {
        let mut sender = replay(true);
        let ack = Response::TypesSynced {
            binary_sha256: sender.image.clone(),
            context: sender.digest.clone(),
            received: CHUNK,
            warnings: Vec::new(),
        };
        let mut wrong = ack.clone();
        if let Response::TypesSynced { context, .. } = &mut wrong {
            *context = "0".repeat(64);
        }
        assert!(sender.accept(wrong).is_err());
        assert_eq!(sender.offset, 0);
        assert!(sender.accept(ack.clone()).unwrap().is_none());
        assert!(sender.accept(ack).is_err());
        assert_eq!(sender.offset, CHUNK);
    }
}
