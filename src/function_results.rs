//! Per-function result coordination shared by the desktop and measurement
//! harnesses: program-context identity, exact lookup, admission bound to the
//! request that produced a result, refresh bypass, and miss preparation.
//!
//! Misses run in the existing warm worker, as navigation always has. A stored
//! result therefore reflects the engine knowledge when it was computed, like
//! Ghidra's decompiler cache; Refresh always recomputes. A different miss
//! policy (such as a fresh, canonical engine context) belongs in
//! [`FunctionResults::miss_requests`] alone.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};

use sha2::{Digest, Sha256};

use crate::function_presentation::{PreparedDecompilation, PreparedGraph};
use crate::model::{FunctionInfo, Request};
use crate::result_store::{
    Admission, DecompileKey, FunctionKey, MetadataOwner, ProgramContext, ResultOrigin, ResultStore,
    Retained, Shared, StoreCounters, StoreUsage,
};
use crate::semantic::{LocalIdentity, LocalRename};
use crate::signatures::FunctionSignature;

pub type FunctionStore = ResultStore<PreparedGraph, PreparedDecompilation>;

/// Captured when a function request is sent. A reply is admitted only while
/// its key is still current and the function was not refreshed meanwhile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultBinding {
    pub key: DecompileKey,
    pub refresh: u64,
}

impl ResultBinding {
    pub fn address(&self) -> u64 {
        self.key.function.address
    }
}

/// Stored components for one function; missing ones must be computed.
pub struct FunctionHit {
    pub graph: Option<(Shared<PreparedGraph>, ResultOrigin)>,
    pub decompiled: Option<(Shared<PreparedDecompilation>, ResultOrigin)>,
}

impl FunctionHit {
    pub fn complete(&self, decompile: bool) -> bool {
        self.graph.is_some() && (!decompile || self.decompiled.is_some())
    }
}

/// Why stored results were dropped, for measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalidation {
    Refresh = 1,
    LocalNames = 2,
    FunctionNames = 3,
    Inventory = 4,
    Signatures = 5,
    Closed = 6,
    Types = 7,
}

/// Digest of one function's complete ordered local-name overrides, including
/// records the engine may not apply. Printed names alone are insufficient.
pub fn local_override_state(renames: &[LocalRename], function: u64) -> String {
    let mut records: Vec<_> = renames
        .iter()
        .filter(|rename| rename.identity.function == function)
        .map(|rename| (&rename.identity, rename.name.as_str()))
        .collect();
    records.sort_unstable();
    override_digest(&records)
}

fn override_digest(records: &[(&LocalIdentity, &str)]) -> String {
    if records.is_empty() {
        return String::new();
    }
    let mut digest = Sha256::new();
    serde_json::to_writer(&mut digest, records).expect("Local overrides serialize");
    format!("{:x}", digest.finalize())
}

// At most one fixed-length hex digest per edited function. Store them in
// owner order so sparse edits don't need a tree node per owner.
type LocalStates = Box<[(u64, Box<str>)]>;

/// Content projections are built only when their inputs change. Neither lookup
/// nor navigation walks the program inventory or all local override records.
struct Inputs {
    functions: Vec<FunctionInfo>,
    locals: Vec<LocalRename>,
}

struct InputState {
    local_digest: [u8; 32],
    inventory: String,
    names: String,
    locals: LocalStates,
    metadata_bytes: usize,
}

pub(crate) fn inventory_digests(functions: &[FunctionInfo]) -> (String, String) {
    let mut inventory = Sha256::new();
    let mut names = Sha256::new();
    for function in functions {
        inventory.update(function.address.to_le_bytes());
        names.update(function.address.to_le_bytes());
        names.update((function.name.len() as u64).to_le_bytes());
        names.update(function.name.as_bytes());
    }
    (
        format!("{:x}", inventory.finalize()),
        format!("{:x}", names.finalize()),
    )
}

impl Inputs {
    fn preparation_bytes(&self) -> usize {
        let mut bytes = crate::result_store::Bytes::of::<Self>()
            .slots::<FunctionInfo>(self.functions.capacity())
            .slots::<LocalRename>(self.locals.capacity());
        for function in &self.functions {
            bytes = bytes.plus(function.name.capacity());
        }
        for local in &self.locals {
            bytes = bytes
                .plus(local.name.capacity())
                .plus(local.identity.engine.capacity())
                .plus(local.identity.verification.capacity());
        }
        // Temporary sorted references and the completed digest table can
        // coexist with the input iterator backing. Report a conservative bound.
        bytes
            .total()
            .and_then(|bytes| bytes.checked_mul(2))
            .unwrap_or(usize::MAX)
    }
}

impl InputState {
    fn compute(functions: &[FunctionInfo], renames: &[LocalRename]) -> Self {
        let _preparation = crate::performance::span("function_result_context_preparation");
        let (inventory, names) = inventory_digests(functions);
        let mut ordered: Vec<_> = renames
            .iter()
            .map(|rename| (&rename.identity, rename.name.as_str()))
            .collect();
        // Preserve the canonical identity/name order within each function.
        ordered.sort_unstable_by_key(|&(id, name)| (id.function, id, name));
        let mut digest = Sha256::new();
        let mut bytes = 4096usize; // shared context and key bookkeeping
        let locals: LocalStates = ordered
            .chunk_by(|a, b| a.0.function == b.0.function)
            .map(|records| {
                let function = records[0].0.function;
                let state = override_digest(records).into_boxed_str();
                digest.update(function.to_le_bytes());
                digest.update(state.as_bytes());
                bytes = bytes.saturating_add(state.len());
                (function, state)
            })
            .collect();
        Self {
            metadata_bytes: bytes.saturating_add(size_of_val(&*locals)),
            inventory,
            names,
            locals,
            local_digest: digest.finalize().into(),
        }
    }
}

pub struct FunctionResults {
    store: FunctionStore,
    binary_sha256: String,
    signature_state: String,
    signature_entries: Vec<u64>,
    listing_state: String,
    debug_state: String,
    inventory_state: String,
    function_name_state: String,
    local_states: LocalStates,
    local_digest: [u8; 32],
    // Only one request can be in flight. A refresh serial also conservatively
    // rejects a reply if another function was refreshed while it was running.
    refresh: u64,
    graph_epoch: u64,
    input_job: Option<Receiver<(u64, InputState)>>,
    input_epoch: u64,
    next_inputs: Option<Inputs>,
    input_failed: bool,
    preparation_bytes: usize,
}

impl Default for FunctionResults {
    fn default() -> Self {
        Self::new(crate::resources::budgets().results)
    }
}

impl FunctionResults {
    pub fn new(budget: usize) -> Self {
        Self {
            store: ResultStore::new(budget),
            binary_sha256: String::new(),
            signature_state: String::new(),
            signature_entries: Vec::new(),
            listing_state: String::new(),
            debug_state: String::new(),
            inventory_state: String::new(),
            function_name_state: String::new(),
            refresh: 0,
            graph_epoch: 0,
            local_states: Default::default(),
            local_digest: Default::default(),
            input_job: None,
            input_epoch: 0,
            next_inputs: None,
            input_failed: false,
            preparation_bytes: 0,
        }
    }

    /// A newly opened or restored binary with its committed signature state.
    pub fn open(&mut self, binary_sha256: &str, signatures: &[FunctionSignature]) {
        self.store.clear();
        self.refresh = self.refresh.wrapping_add(1);
        self.local_states = Default::default();
        self.local_digest = Default::default();
        self.input_epoch = self.input_epoch.wrapping_add(1);
        self.next_inputs = None;
        self.input_failed = false;
        self.binary_sha256 = binary_sha256.into();
        self.set_signatures(signatures, crate::signatures::state_digest(signatures));
        self.publish_context();
    }

    pub(crate) fn set_listing_state(&mut self, state: &str) {
        if self.listing_state != state {
            self.listing_state = state.into();
            self.refresh = self.refresh.wrapping_add(1);
            self.publish_context();
        }
    }

    // Older sidecars can be unordered. Keep their authored order intact and
    // index only the committed addresses for repeated decompiler draws.
    fn set_signatures(&mut self, signatures: &[FunctionSignature], digest: String) {
        self.signature_state = digest;
        self.signature_entries.clear();
        self.signature_entries
            .extend(signatures.iter().map(|s| s.function));
        self.signature_entries.sort_unstable();
    }

    pub(crate) fn has_signature(&self, entry: u64) -> bool {
        self.signature_entries.binary_search(&entry).is_ok()
    }

    pub(crate) fn signature_digest(&self) -> &str {
        &self.signature_state
    }

    pub fn set_debug_state(&mut self, state: &str) {
        if self.debug_state != state {
            self.debug_state = state.into();
            self.refresh = self.refresh.wrapping_add(1);
            self.publish_context();
        }
    }

    pub fn close(&mut self) {
        if self.store.context().is_some() {
            crate::performance::event("function_result_invalidation", Invalidation::Closed as u64);
        }
        self.store.clear();
        self.refresh = self.refresh.wrapping_add(1);
        self.local_states = Default::default();
        self.local_digest = Default::default();
        self.input_epoch = self.input_epoch.wrapping_add(1);
        self.next_inputs = None;
        self.input_failed = false;
        self.binary_sha256.clear();
        self.signature_entries.clear();
        self.signature_state.clear();
    }

    /// The committed signature state changed. Staged states never call this.
    pub fn signatures_committed(&mut self, signatures: &[FunctionSignature]) {
        let state = crate::signatures::state_digest(signatures);
        if state != self.signature_state {
            self.set_signatures(signatures, state);
            self.changed(Invalidation::Signatures);
        }
    }

    /// Schedules complete content digests off the UI thread. One running job
    /// and one replaceable input slot bound rapid edits; stale jobs never publish.
    pub fn update_inputs(&mut self, functions: Vec<FunctionInfo>, locals: Vec<LocalRename>) {
        self.next_inputs = Some(Inputs { functions, locals });
        self.input_failed = false;
        self.start_inputs();
    }

    fn start_inputs(&mut self) {
        if self.input_job.is_some() {
            return;
        }
        let Some(inputs) = self.next_inputs.take() else {
            return;
        };
        self.preparation_bytes = inputs.preparation_bytes();
        crate::performance::event(
            "result_store_preparation_bytes",
            self.preparation_bytes as u64,
        );
        let (sender, receiver) = mpsc::sync_channel(1);
        let epoch = self.input_epoch;
        match std::thread::Builder::new()
            .name("function-context".into())
            .spawn(move || {
                let _ = sender.send((
                    epoch,
                    InputState::compute(&inputs.functions, &inputs.locals),
                ));
            }) {
            Ok(_) => self.input_job = Some(receiver),
            Err(_) => self.input_failed = true,
        }
    }

    pub fn preparing(&self) -> bool {
        self.input_job.is_some() || self.next_inputs.is_some()
    }

    pub fn poll_inputs(&mut self) -> bool {
        let Some(job) = &self.input_job else {
            return false;
        };
        match job.try_recv() {
            Ok((epoch, state)) => {
                self.input_job = None;
                self.preparation_bytes = 0;
                if epoch != self.input_epoch {
                    self.start_inputs();
                    return false;
                }
                if self.next_inputs.is_some() {
                    self.start_inputs();
                    return false;
                }
                return self.adopt_inputs(state);
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.input_job = None;
                self.input_failed = true;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
        false
    }

    fn adopt_inputs(&mut self, state: InputState) -> bool {
        if !self
            .store
            .set_metadata_bytes(MetadataOwner::LocalNames, state.metadata_bytes)
        {
            self.input_failed = true;
            return false;
        }
        self.inventory_state = state.inventory;
        self.function_name_state = state.names;
        self.local_states = state.locals;
        self.local_digest = state.local_digest;
        self.publish_context()
    }

    /// A fresh index session is already on the caller's background thread.
    /// Borrow the inventory instead of cloning every name for another job.
    pub(crate) fn prepare_index_inputs(
        &mut self,
        functions: &[FunctionInfo],
        locals: &[LocalRename],
    ) {
        debug_assert!(!self.preparing());
        self.adopt_inputs(InputState::compute(functions, locals));
    }

    pub(crate) fn local_digest(&self) -> [u8; 32] {
        self.local_digest
    }

    pub(crate) fn local_state_ref(&self, address: u64) -> &str {
        self.local_states
            .binary_search_by_key(&address, |row| row.0)
            .map_or("", |n| &*self.local_states[n].1)
    }

    pub fn local_state(&self, address: u64) -> String {
        self.local_state_ref(address).to_owned()
    }

    /// Input projection changed; block hits until content digests are ready.
    pub fn inputs_changed(&mut self, reason: Invalidation) {
        crate::performance::event("function_result_invalidation", reason as u64);
        self.refresh = self.refresh.wrapping_add(1);
    }

    fn changed(&mut self, reason: Invalidation) {
        if self.store.context().is_some() {
            crate::performance::event("function_result_invalidation", reason as u64);
            self.publish_context();
        }
    }

    fn publish_context(&mut self) -> bool {
        self.store.set_context(self.context())
    }

    fn context(&self) -> Arc<ProgramContext> {
        Arc::new(ProgramContext {
            debug_state: self.debug_state.clone(),
            listing_state: self.listing_state.clone(),
            binary_sha256: self.binary_sha256.clone(),
            engine_fingerprint: crate::project::ENGINE_FINGERPRINT,
            signature_fingerprint: crate::signatures::STORAGE_FINGERPRINT,
            signature_state: self.signature_state.clone(),
            inventory_state: self.inventory_state.clone(),
            function_name_state: self.function_name_state.clone(),
        })
    }

    /// A listing proposal computed both digests off-thread. The live set of
    /// graph and decompiler results was frozen by its binding at that point.
    /// Any later worker reply still needs a new binding, even after A→B→A.
    pub(crate) fn listing_edited(
        &mut self,
        state: &str,
        inventory: (String, String),
        impact: &crate::listing_edits::Impact,
    ) {
        self.refresh = self.refresh.wrapping_add(1);
        self.graph_epoch = self.graph_epoch.wrapping_add(1);
        self.listing_state = state.to_owned();
        (self.inventory_state, self.function_name_state) = inventory;
        self.store.listing_edited(self.context(), impact);
    }

    fn key(&self, address: u64) -> Option<FunctionKey> {
        if self.preparing() || self.input_failed {
            return None;
        }
        Some(FunctionKey {
            context: self.store.context()?.clone(),
            address,
        })
    }

    /// The binding for a request about to be sent for `address`.
    pub fn binding(&self, address: u64, local_override_state: String) -> Option<ResultBinding> {
        Some(ResultBinding {
            key: DecompileKey {
                function: self.key(address)?,
                local_override_state,
            },
            refresh: self.refresh,
        })
    }

    pub fn lookup(&mut self, address: u64, local_override_state: &str) -> FunctionHit {
        let lookup = crate::performance::span("function_result_lookup");
        let Some(key) = self.key(address) else {
            lookup.finish(0);
            return FunctionHit {
                graph: None,
                decompiled: None,
            };
        };
        let hit = self.store.lookup(&key, local_override_state);
        lookup.finish(u64::from(hit.graph.is_some()) + u64::from(hit.decompiled.is_some()));
        FunctionHit {
            graph: hit.graph,
            decompiled: hit.decompiled,
        }
    }

    pub(crate) fn preview(&self, address: u64) -> Option<FunctionHit> {
        let hit = self
            .store
            .preview(&self.key(address)?, &self.local_state(address))?;
        Some(FunctionHit {
            graph: hit.graph,
            decompiled: hit.decompiled,
        })
    }

    /// Listing conflicts must include every resident instruction, even in a
    /// graph older than the most recent functions selected for a project save.
    pub(crate) fn resident_graphs(&self) -> Vec<Shared<PreparedGraph>> {
        self.store.resident_graphs().cloned().collect()
    }

    pub(crate) fn resident_decompilations(&self) -> Vec<Shared<PreparedDecompilation>> {
        self.store.resident_decompilations().cloned().collect()
    }

    pub(crate) fn graph_epoch(&self) -> u64 {
        self.graph_epoch
    }

    /// Snapshot only results whose complete input projection is committed.
    pub fn snapshot(&self) -> Vec<FunctionHit> {
        if self.preparing() || self.input_failed {
            return Vec::new();
        }
        self.store
            .snapshot(crate::project::MAX_SAVED_FUNCTIONS)
            .into_iter()
            .map(|(address, hit, state)| FunctionHit {
                graph: hit.graph,
                decompiled: (state == self.local_state_ref(address))
                    .then_some(hit.decompiled)
                    .flatten(),
            })
            .collect()
    }

    /// Warm-worker miss policy: request each missing component from the
    /// existing worker, which already holds the replayed program context.
    pub fn miss_requests(hit: &FunctionHit, address: u64, decompile: bool) -> Vec<Request> {
        if hit.graph.is_none() {
            crate::performance::event("function_result_miss_graph", address);
            // The graph reply schedules decompilation when it is still missing.
            return vec![Request::Graph { address }];
        }
        if decompile && hit.decompiled.is_none() {
            crate::performance::event("function_result_miss_decompile", address);
            return vec![Request::Decompile { address }];
        }
        Vec::new()
    }

    pub fn current(&self, binding: Option<&ResultBinding>) -> bool {
        binding.is_some_and(|binding| {
            self.store.context() == Some(&binding.key.function.context)
                && !self.preparing()
                && !self.input_failed
                && self.refresh == binding.refresh
        })
    }

    /// Stores a validated graph when its binding is still current; the result
    /// is displayable either way. `protect` is the displayed function.
    pub fn admit_graph(
        &mut self,
        binding: Option<&ResultBinding>,
        graph: PreparedGraph,
        origin: ResultOrigin,
        protect: Option<u64>,
    ) -> Shared<PreparedGraph> {
        self.graph_epoch = self.graph_epoch.wrapping_add(1);
        let current = self.current(binding);
        let admission = match (current, binding) {
            (true, Some(binding)) => {
                self.store
                    .admit_graph(&binding.key.function, graph, origin, protect)
            }
            _ => self.uncached(graph),
        };
        self.report(admission)
    }

    pub fn admit_decompilation(
        &mut self,
        binding: Option<&ResultBinding>,
        code: PreparedDecompilation,
        origin: ResultOrigin,
        protect: Option<u64>,
    ) -> Shared<PreparedDecompilation> {
        self.graph_epoch = self.graph_epoch.wrapping_add(1);
        let current = self.current(binding);
        let admission = match (current, binding) {
            (true, Some(binding)) => {
                self.store
                    .admit_decompilation(&binding.key, code, origin, protect)
            }
            _ => self.uncached(code),
        };
        self.report(admission)
    }

    /// Displays without storing, still charged to the uncached-current slot.
    fn uncached<T: Retained>(&mut self, value: T) -> Admission<T> {
        Admission::Uncached(self.store.uncached(value))
    }

    fn report<T>(&self, admission: Admission<T>) -> Shared<T> {
        let usage = self.usage();
        crate::performance::event("function_result_admitted", u64::from(admission.stored()));
        crate::performance::result_store_usage(usage, self.store.counters());
        admission.into_shared()
    }

    /// Refresh bypasses the store: both components are recomputed and any
    /// reply already in flight for this function is no longer storable.
    pub fn refresh(&mut self, address: u64) {
        crate::performance::event("function_result_invalidation", Invalidation::Refresh as u64);
        self.store.invalidate(address);
        self.bump_refresh(address);
    }

    /// Decompiler-only Refresh or a local-name edit in this function.
    pub fn refresh_decompilation(&mut self, address: u64, reason: Invalidation) {
        crate::performance::event("function_result_invalidation", reason as u64);
        self.store.invalidate_decompilation(address);
        self.bump_refresh(address);
    }

    /// A project type can be referenced by any function. Its graph is independent.
    pub(crate) fn types_changed(&mut self) {
        self.store.invalidate_decompilations();
        self.inputs_changed(Invalidation::Types);
    }

    fn bump_refresh(&mut self, _address: u64) {
        self.refresh = self.refresh.wrapping_add(1);
    }

    /// Charges the adopted import/export table and its presentation beside,
    /// not instead of, the local-name metadata. Returns whether it fits.
    pub fn set_linkage_bytes(&mut self, bytes: usize) -> bool {
        self.store.set_metadata_bytes(MetadataOwner::Linkage, bytes)
    }

    /// Charges the Program-listing view cache beside the other metadata.
    /// Returns whether it fits; a refused charge keeps the previous one.
    pub fn set_listing_bytes(&mut self, bytes: usize) -> bool {
        self.store.set_metadata_bytes(MetadataOwner::Listing, bytes)
    }

    /// The program context requests are bound to now, if one is published
    /// and no input change is being prepared.
    pub fn current_context(&self) -> Option<&Arc<crate::result_store::ProgramContext>> {
        if self.preparing() || self.input_failed {
            return None;
        }
        self.store.context()
    }

    /// Before a text job shares the adopted linkage table, retain its existing
    /// metadata charge through the last Arc, including binary replacement.
    pub fn share_linkage_charge(&mut self, linkage: &Arc<crate::linkage::Linkage>) -> bool {
        self.store.share_metadata(MetadataOwner::Linkage, linkage)
    }

    pub fn reserve_transient(
        &mut self,
        bytes: usize,
        protect: &[u64],
    ) -> Option<crate::result_store::TransientReservation> {
        self.store.reserve_transient(bytes, protect)
    }

    pub fn grow_transient(
        &mut self,
        reservation: &crate::result_store::TransientReservation,
        bytes: usize,
        protect: &[u64],
    ) -> bool {
        self.store.grow_transient(reservation, bytes, protect)
    }

    pub fn usage(&self) -> StoreUsage {
        let mut usage = self.store.usage();
        usage.preparation = self.preparation_bytes.saturating_add(
            self.next_inputs
                .as_ref()
                .map_or(0, Inputs::preparation_bytes),
        );
        usage
    }

    pub fn can_replace_discovery(
        &self,
        new: &Arc<crate::call_analysis::CallIndex>,
        old: &Arc<crate::call_analysis::CallIndex>,
        saved_owner: bool,
        protect: &[u64],
    ) -> bool {
        self.store.can_replace_publication(
            new.snapshot(),
            new,
            (old.snapshot(), old),
            1 + usize::from(saved_owner),
            protect,
        )
    }

    pub fn retain_discovery(
        &mut self,
        index: &Arc<crate::call_analysis::CallIndex>,
        protect: &[u64],
    ) -> bool {
        self.store
            .retain_publication(index.snapshot(), index, protect)
    }

    pub fn counters(&self) -> StoreCounters {
        self.store.counters()
    }
}
