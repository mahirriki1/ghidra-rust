//! Bounded in-memory store of immutable, validated per-function results.
//!
//! Each payload is charged by allocation capacity when it is admitted and the
//! charge is released only when its last owner drops. Views, save jobs, and
//! other snapshots therefore keep evicted or invalidated payloads charged, and
//! repeated snapshots of one payload never count twice or bypass the budget.
//! Only reconstructible analysis is stored; annotations never enter the store.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Retained-result allocation budget: function payloads, their prepared
/// presentation data, keys, bookkeeping, and the shared discovery publication.
/// This bounds the store, not total desktop memory.
pub const RESULT_STORE_BUDGET: usize = 64 * 1024 * 1024;

/// Fixed bookkeeping charged per stored component: the index slot, the shared
/// allocation header, and its key.
// Includes sparse B-tree node slack, Arc headers, context and key storage,
// and up to one (last use, address) pair per record during eviction.
const COMPONENT_OVERHEAD: usize = 2048;
// At most 1 KiB of age/address hints, allocated only under pressure.
const EVICTION_WINDOW: usize = 64;

/// Allocation bytes a value retains, including its own size. `None` means the
/// count overflowed; such a value can never be admitted.
pub trait Retained {
    fn retained_bytes(&self) -> Option<usize>;
}

/// Checked allocation-capacity accumulator.
#[derive(Clone, Copy, Debug)]
pub struct Bytes(Option<usize>);

impl Bytes {
    pub fn of<T>() -> Self {
        Self(Some(size_of::<T>()))
    }

    pub fn plus(self, bytes: usize) -> Self {
        Self(self.0.and_then(|total| total.checked_add(bytes)))
    }

    /// Adds another checked count; an overflowed count stays overflowed.
    pub fn add_total(self, other: Option<usize>) -> Self {
        match other {
            Some(bytes) => self.plus(bytes),
            None => Self(None),
        }
    }

    /// Backing storage of `capacity` elements, excluding their heap data.
    pub fn slots<T>(self, capacity: usize) -> Self {
        match capacity.checked_mul(size_of::<T>()) {
            Some(bytes) => self.plus(bytes),
            None => Self(None),
        }
    }

    pub fn total(self) -> Option<usize> {
        self.0
    }
}

#[derive(Default)]
struct Ledger {
    charged: AtomicUsize,
}

impl Ledger {
    fn charged(&self) -> usize {
        self.charged.load(Ordering::Acquire)
    }
}

/// Shared transient allocation charge. Cloning a token never charges it twice.
#[derive(Clone)]
pub struct TransientReservation(Arc<ReservationCharge>);

struct ReservationCharge {
    bytes: AtomicUsize,
    ledger: Arc<Ledger>,
}

impl TransientReservation {
    pub fn capacity(&self) -> usize {
        self.bytes() - size_of::<ReservationCharge>() - 2 * size_of::<usize>()
    }

    pub fn bytes(&self) -> usize {
        self.0.bytes.load(Ordering::Acquire)
    }
}

impl Drop for ReservationCharge {
    fn drop(&mut self) {
        self.ledger
            .charged
            .fetch_sub(self.bytes.load(Ordering::Acquire), Ordering::AcqRel);
    }
}

/// One immutable payload and its allocation charge.
pub struct Stored<T> {
    value: T,
    bytes: usize,
    ledger: Arc<Ledger>,
}

impl<T> Stored<T> {
    fn charge(value: T, bytes: usize, ledger: &Arc<Ledger>) -> Arc<Self> {
        ledger.charged.fetch_add(bytes, Ordering::AcqRel);
        Arc::new(Self {
            value,
            bytes,
            ledger: ledger.clone(),
        })
    }

    /// Bytes charged for this payload while any owner retains it.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl<T> Deref for Stored<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> Drop for Stored<T> {
    fn drop(&mut self) {
        self.ledger.charged.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

pub type Shared<T> = Arc<Stored<T>>;

/// Every program-wide input that can change engine output. Only a verified
/// listing transaction can transfer independent records to a new context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramContext {
    /// Digest of analyst-owned instruction, data and function boundaries.
    pub listing_state: String,
    pub debug_state: String,
    pub binary_sha256: String,
    pub engine_fingerprint: &'static str,
    pub signature_fingerprint: &'static str,
    /// Digest of the complete committed signature state, including records
    /// the engine could not apply.
    pub signature_state: String,
    /// Advances whenever the analyzed function inventory changes.
    pub inventory_state: String,
    /// Advances whenever a function name replayed to the engine changes.
    pub function_name_state: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionKey {
    pub context: Arc<ProgramContext>,
    pub address: u64,
}

/// Decompiled output also depends on that function's local-name overrides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecompileKey {
    pub function: FunctionKey,
    pub local_override_state: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResultOrigin {
    Computed,
    /// Restored from a project; provenance stays visible until recomputed.
    Saved,
}

/// What admission did with a payload. Both carry a displayable result.
pub enum Admission<T> {
    Stored(Shared<T>),
    /// The budget, a context change, or an uncountable size prevented storage.
    /// The payload is charged to the single uncached-current slot instead.
    Uncached(Shared<T>),
}

impl<T> Admission<T> {
    pub fn into_shared(self) -> Shared<T> {
        match self {
            Self::Stored(value) | Self::Uncached(value) => value,
        }
    }

    pub fn stored(&self) -> bool {
        matches!(self, Self::Stored(_))
    }
}

struct Component<T> {
    value: Shared<T>,
    origin: ResultOrigin,
}

impl<T> Component<T> {
    fn pinned(&self) -> bool {
        Arc::strong_count(&self.value) > 1
    }
}

struct Record<G, D> {
    graph: Option<Component<G>>,
    decompiled: Option<(String, Component<D>)>,
    used: u64,
}

impl<G, D> Record<G, D> {
    fn hit(&self, local_override_state: &str) -> Hit<G, D> {
        Hit {
            graph: self
                .graph
                .as_ref()
                .map(|graph| (graph.value.clone(), graph.origin)),
            decompiled: self
                .decompiled
                .as_ref()
                .filter(|(state, _)| state == local_override_state)
                .map(|(_, code)| (code.value.clone(), code.origin)),
        }
    }

    fn indexed(&self) -> (usize, usize) {
        let mut total = 0;
        let mut pinned = 0;
        if let Some(graph) = &self.graph {
            total += graph.value.bytes;
            pinned += if graph.pinned() { graph.value.bytes } else { 0 };
        }
        if let Some((_, code)) = &self.decompiled {
            total += code.value.bytes;
            pinned += if code.pinned() { code.value.bytes } else { 0 };
        }
        (total, pinned)
    }

    /// Release only as much as necessary at this address. Prefer retaining
    /// the graph (usable by itself for navigation) if either component fits.
    fn evict_unpinned(&mut self, needed: usize) -> usize {
        let mut released = 0;
        let graph = self
            .graph
            .as_ref()
            .filter(|v| !v.pinned())
            .map_or(0, |v| v.value.bytes);
        if self.decompiled.as_ref().is_some_and(|(_, code)| {
            !code.pinned() && (code.value.bytes >= needed || graph < needed)
        }) {
            released += self
                .decompiled
                .take()
                .map_or(0, |(_, code)| code.value.bytes);
        }
        if released < needed && graph != 0 {
            self.graph = None;
            released += graph;
        }
        released
    }

    fn is_empty(&self) -> bool {
        self.graph.is_none() && self.decompiled.is_none()
    }
}

/// Stored components for one exact key. Missing components must be computed.
pub struct Hit<G, D> {
    pub graph: Option<(Shared<G>, ResultOrigin)>,
    pub decompiled: Option<(Shared<D>, ResultOrigin)>,
}

/// Cumulative store events, for measurement only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreCounters {
    pub admitted: u64,
    pub uncached: u64,
    pub evicted: u64,
    pub evicted_bytes: u64,
    pub invalidated: u64,
}

/// Point-in-time accounting, for measurement only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreUsage {
    pub budget: usize,
    /// Every live admitted allocation, indexed or not.
    pub charged: usize,
    pub indexed: usize,
    /// Charged bytes that eviction cannot release because a snapshot or
    /// another owner retains them.
    pub pinned: usize,
    pub uncached: usize,
    pub records: usize,
    /// Temporary context/preparation allocations, outside retained payloads.
    pub preparation: usize,
}

struct ExternalLease {
    alive: Box<dyn Fn() -> bool + Send + Sync>,
    bytes: usize,
    identity: usize,
}

/// Independent holders of session metadata within the shared budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataOwner {
    /// Local-name override states and context bookkeeping.
    LocalNames,
    /// The adopted import/export table and its Symbol Tree presentation.
    Linkage,
    /// Function views cached for the Program-scope Listing.
    Listing,
}

impl MetadataOwner {
    const COUNT: usize = 3;
}

pub struct ResultStore<G, D> {
    context: Option<Arc<ProgramContext>>,
    records: BTreeMap<u64, Record<G, D>>,
    oldest: Vec<(u64, u64)>,
    external: RefCell<Vec<ExternalLease>>,
    /// Session metadata bytes, charged per owner so owners never overwrite
    /// each other's share of the budget.
    metadata: [usize; MetadataOwner::COUNT],
    ledger: Arc<Ledger>,
    uncached: Arc<Ledger>,
    budget: usize,
    clock: u64,
    counters: StoreCounters,
}

impl<G: Retained, D: Retained> ResultStore<G, D> {
    pub fn new(budget: usize) -> Self {
        Self {
            context: None,
            records: BTreeMap::new(),
            oldest: Vec::new(),
            external: RefCell::new(Vec::new()),
            metadata: [0; MetadataOwner::COUNT],
            ledger: Arc::default(),
            uncached: Arc::default(),
            budget,
            clock: 0,
            counters: StoreCounters::default(),
        }
    }

    pub fn context(&self) -> Option<&Arc<ProgramContext>> {
        self.context.as_ref()
    }

    /// Adopts the current program context. Results from any other context
    /// become unreachable and are dropped. Returns whether it changed.
    pub fn set_context(&mut self, context: Arc<ProgramContext>) -> bool {
        if self.context.as_ref() == Some(&context) {
            return false;
        }
        self.invalidate_all();
        self.context = Some(context);
        true
    }

    /// Called only with the invalidation set computed over the full resident
    /// snapshot. Keep the leases, provenance and LRU order of other entries.
    pub(crate) fn listing_edited(
        &mut self,
        context: Arc<ProgramContext>,
        impact: &crate::listing_edits::Impact,
    ) {
        if self.context.as_ref().is_none_or(|old| {
            old.binary_sha256 != context.binary_sha256
                || old.debug_state != context.debug_state
                || old.engine_fingerprint != context.engine_fingerprint
                || old.signature_fingerprint != context.signature_fingerprint
                || old.signature_state != context.signature_state
        }) {
            self.invalidate_all();
        } else {
            self.records.retain(|entry, record| {
                if impact.invalidates_graph(*entry) {
                    self.counters.invalidated += 1;
                    return false;
                }
                if impact.consumers.contains(entry) && record.decompiled.take().is_some() {
                    self.counters.invalidated += 1;
                }
                !record.is_empty()
            });
        }
        self.context = Some(context);
    }

    /// Drops every stored result and the context, as for a closed binary.
    pub fn clear(&mut self) {
        self.invalidate_all();
        self.context = None;
        self.metadata = [0; MetadataOwner::COUNT];
    }

    fn invalidate_all(&mut self) {
        self.counters.invalidated += self.records.len() as u64;
        self.records.clear();
        self.oldest = Vec::new();
    }

    /// The exact stored components; marks them most recently used.
    pub fn lookup(&mut self, key: &FunctionKey, local_override_state: &str) -> Hit<G, D> {
        let mut hit = Hit {
            graph: None,
            decompiled: None,
        };
        if self.context.as_ref() != Some(&key.context) {
            return hit;
        }
        self.clock += 1;
        if let Some(record) = self.records.get_mut(&key.address) {
            record.used = self.clock;
            hit = record.hit(local_override_state);
        }
        hit
    }

    /// Read a single charged result without promoting a hovered row in the LRU.
    pub(crate) fn preview(
        &self,
        key: &FunctionKey,
        local_override_state: &str,
    ) -> Option<Hit<G, D>> {
        if self.context.as_ref()? != &key.context {
            return None;
        }
        Some(self.records.get(&key.address)?.hit(local_override_state))
    }

    pub(crate) fn resident_graphs(&self) -> impl Iterator<Item = &Shared<G>> {
        self.records
            .values()
            .filter_map(|record| record.graph.as_ref().map(|graph| &graph.value))
    }

    pub(crate) fn resident_decompilations(&self) -> impl Iterator<Item = &Shared<D>> {
        self.records
            .values()
            .filter_map(|record| record.decompiled.as_ref().map(|(_, code)| &code.value))
    }

    /// Pins a bounded most-recent-first save snapshot without copying payloads.
    /// Save jobs keep these allocations charged even if the store invalidates.
    pub fn snapshot(&self, maximum: usize) -> Vec<(u64, Hit<G, D>, String)> {
        let mut records: Vec<_> = self.records.iter().collect();
        records.sort_by_key(|(_, record)| std::cmp::Reverse(record.used));
        records
            .into_iter()
            .take(maximum)
            .map(|(&address, record)| {
                (
                    address,
                    Hit {
                        graph: record.graph.as_ref().map(|v| (v.value.clone(), v.origin)),
                        decompiled: record
                            .decompiled
                            .as_ref()
                            .map(|(_, v)| (v.value.clone(), v.origin)),
                    },
                    record
                        .decompiled
                        .as_ref()
                        .map_or_else(String::new, |(state, _)| state.clone()),
                )
            })
            .collect()
    }

    /// Stores a graph/listing result, replacing any graph for the address.
    pub fn admit_graph(
        &mut self,
        key: &FunctionKey,
        value: G,
        origin: ResultOrigin,
        protect: Option<u64>,
    ) -> Admission<G> {
        let Some(bytes) = self.admission_bytes(&key.context, &value, 0) else {
            return Admission::Uncached(self.uncached(value));
        };
        if let Some(record) = self.records.get_mut(&key.address) {
            record.graph = None;
            if record.is_empty() {
                self.records.remove(&key.address);
            }
        }
        if !self.make_room(bytes, &[key.address, protect.unwrap_or(key.address)]) {
            return Admission::Uncached(self.uncached(value));
        }
        let shared = Stored::charge(value, bytes, &self.ledger);
        self.record(key.address).graph = Some(Component {
            value: shared.clone(),
            origin,
        });
        self.counters.admitted += 1;
        Admission::Stored(shared)
    }

    /// Stores one indivisible decompilation (text, mappings, semantics and
    /// prototype together) for its exact local-override state.
    pub fn admit_decompilation(
        &mut self,
        key: &DecompileKey,
        value: D,
        origin: ResultOrigin,
        protect: Option<u64>,
    ) -> Admission<D> {
        let address = key.function.address;
        let state = key.local_override_state.len();
        let Some(bytes) = self.admission_bytes(&key.function.context, &value, state) else {
            return Admission::Uncached(self.uncached(value));
        };
        if let Some(record) = self.records.get_mut(&address) {
            record.decompiled = None;
            if record.is_empty() {
                self.records.remove(&address);
            }
        }
        if !self.make_room(bytes, &[address, protect.unwrap_or(address)]) {
            return Admission::Uncached(self.uncached(value));
        }
        let shared = Stored::charge(value, bytes, &self.ledger);
        self.record(address).decompiled = Some((
            key.local_override_state.clone(),
            Component {
                value: shared.clone(),
                origin,
            },
        ));
        self.counters.admitted += 1;
        Admission::Stored(shared)
    }

    /// Reserve before allocating transient source, result, or scratch storage.
    /// Tokens remain charged through clear/open and while background jobs retain them.
    pub fn reserve_transient(
        &mut self,
        bytes: usize,
        protect: &[u64],
    ) -> Option<TransientReservation> {
        let bytes = bytes.checked_add(size_of::<ReservationCharge>() + 2 * size_of::<usize>())?;
        if !self.make_room(bytes, protect) {
            return None;
        }
        self.ledger.charged.fetch_add(bytes, Ordering::AcqRel);
        crate::performance::event("search_reserved_bytes", bytes as u64);
        Some(TransientReservation(Arc::new(ReservationCharge {
            bytes: AtomicUsize::new(bytes),
            ledger: Arc::clone(&self.ledger),
        })))
    }

    /// Grow one existing charge; only the store owner can admit more storage.
    pub fn grow_transient(
        &mut self,
        reservation: &TransientReservation,
        bytes: usize,
        protect: &[u64],
    ) -> bool {
        if !Arc::ptr_eq(&self.ledger, &reservation.0.ledger)
            || reservation.bytes().checked_add(bytes).is_none()
            || !self.make_room(bytes, protect)
        {
            return false;
        }
        self.ledger.charged.fetch_add(bytes, Ordering::AcqRel);
        reservation.0.bytes.fetch_add(bytes, Ordering::AcqRel);
        true
    }

    /// Reserve shared discovery allocations without taking ownership. The
    /// charge survives index replacement while a save still pins the snapshot.
    /// Failed reservation defers publication; it never exceeds the cap.
    pub fn retain_publication<
        T: Retained + Send + Sync + 'static,
        U: Retained + Send + Sync + 'static,
    >(
        &mut self,
        snapshot: &Arc<T>,
        indexes: &Arc<U>,
        protect: &[u64],
    ) -> bool {
        self.reap_external();
        let snapshot_id = Arc::as_ptr(snapshot) as usize;
        let index_id = Arc::as_ptr(indexes) as usize;
        let leases = self.external.borrow();
        let snapshot_bytes = if leases.iter().any(|lease| lease.identity == snapshot_id) {
            0
        } else {
            let Some(bytes) = snapshot
                .retained_bytes()
                .and_then(|n| n.checked_add(COMPONENT_OVERHEAD))
            else {
                return false;
            };
            bytes
        };
        let index_bytes =
            if index_id == snapshot_id || leases.iter().any(|lease| lease.identity == index_id) {
                0
            } else {
                let Some(bytes) = indexes
                    .retained_bytes()
                    .and_then(|n| n.checked_add(COMPONENT_OVERHEAD))
                else {
                    return false;
                };
                bytes
            };
        drop(leases);
        let Some(bytes) = snapshot_bytes.checked_add(index_bytes) else {
            return false;
        };
        if !self.make_room(bytes, protect) {
            return false;
        }
        for (identity, bytes, alive) in [
            (snapshot_id, snapshot_bytes, {
                let weak = Arc::downgrade(snapshot);
                Box::new(move || weak.strong_count() != 0) as Box<dyn Fn() -> bool + Send + Sync>
            }),
            (index_id, index_bytes, {
                let weak = Arc::downgrade(indexes);
                Box::new(move || weak.strong_count() != 0) as Box<dyn Fn() -> bool + Send + Sync>
            }),
        ] {
            if bytes != 0 {
                self.ledger.charged.fetch_add(bytes, Ordering::AcqRel);
                self.external.borrow_mut().push(ExternalLease {
                    alive,
                    bytes,
                    identity,
                });
            }
        }
        true
    }

    /// Preflight a publication swap while preserving the old UI publication
    /// if save pins would still prevent admission after releasing UI owners.
    pub fn can_replace_publication<T: Retained, U: Retained>(
        &self,
        snapshot: &Arc<T>,
        indexes: &Arc<U>,
        previous: (&Arc<T>, &Arc<U>),
        snapshot_owners_released: usize,
        protect: &[u64],
    ) -> bool {
        self.reap_external();
        let leases = self.external.borrow();
        let charge = |identity| {
            leases
                .iter()
                .find(|lease| lease.identity == identity)
                .map_or(0, |lease| lease.bytes)
        };
        let new_bytes = |identity, value: Option<usize>| {
            if charge(identity) != 0 {
                Some(0)
            } else {
                value?.checked_add(COMPONENT_OVERHEAD)
            }
        };
        let Some(needed) = new_bytes(Arc::as_ptr(snapshot) as usize, snapshot.retained_bytes())
            .and_then(|s| {
                new_bytes(Arc::as_ptr(indexes) as usize, indexes.retained_bytes())
                    .and_then(|i| s.checked_add(i))
            })
        else {
            return false;
        };
        let mut released = 0usize;
        if Arc::strong_count(previous.1) == 1 {
            released = charge(Arc::as_ptr(previous.1) as usize);
            if Arc::strong_count(previous.0) <= snapshot_owners_released {
                released = released.saturating_add(charge(Arc::as_ptr(previous.0) as usize));
            }
        }
        for (address, record) in &self.records {
            if !protect.contains(address) {
                let (total, pinned) = record.indexed();
                released = released.saturating_add(total.saturating_sub(pinned));
            }
        }
        self.ledger
            .charged()
            .saturating_add(self.metadata())
            .saturating_sub(released)
            .checked_add(needed)
            .is_some_and(|total| total <= self.budget)
    }

    fn reap_external(&self) {
        self.external.borrow_mut().retain(|lease| {
            if (lease.alive)() {
                true
            } else {
                self.ledger.charged.fetch_sub(lease.bytes, Ordering::AcqRel);
                false
            }
        });
    }

    fn metadata(&self) -> usize {
        self.metadata
            .iter()
            .fold(0usize, |total, bytes| total.saturating_add(*bytes))
    }

    /// Move an existing metadata charge onto its immutable owner's lifetime.
    /// A text job can then share that owner through clear/open without copying
    /// or charging its payload a second time. Admission adds bookkeeping only.
    pub fn share_metadata<T: Send + Sync + 'static>(
        &mut self,
        owner: MetadataOwner,
        value: &Arc<T>,
    ) -> bool {
        self.reap_external();
        let identity = Arc::as_ptr(value) as usize;
        if self
            .external
            .borrow()
            .iter()
            .any(|lease| lease.identity == identity)
        {
            return true;
        }
        let slot = owner as usize;
        if self.metadata[slot] == 0 {
            return false;
        }
        let Some(bytes) = self.metadata[slot].checked_add(COMPONENT_OVERHEAD) else {
            return false;
        };
        if !self.make_room(COMPONENT_OVERHEAD, &[]) {
            return false;
        }
        let weak = Arc::downgrade(value);
        self.external.borrow_mut().push(ExternalLease {
            identity,
            bytes,
            alive: Box::new(move || weak.strong_count() != 0),
        });
        self.ledger.charged.fetch_add(bytes, Ordering::AcqRel);
        self.metadata[slot] = 0;
        true
    }

    /// Replaces one owner's metadata charge, evicting results to make room.
    /// A refused charge leaves the owner's previous charge in place.
    pub fn set_metadata_bytes(&mut self, owner: MetadataOwner, bytes: usize) -> bool {
        let slot = owner as usize;
        let extra = bytes.saturating_sub(self.metadata[slot]);
        if !self.make_room(extra, &[]) {
            return false;
        }
        self.metadata[slot] = bytes;
        true
    }

    /// Refresh: both components of one function are recomputed.
    pub fn invalidate(&mut self, address: u64) {
        if self.records.remove(&address).is_some() {
            self.counters.invalidated += 1;
        }
    }

    /// A local-name edit: only that function's decompilation is recomputed.
    pub fn invalidate_decompilation(&mut self, address: u64) {
        if let Some(record) = self.records.get_mut(&address)
            && record.decompiled.take().is_some()
        {
            self.counters.invalidated += 1;
            if record.is_empty() {
                self.records.remove(&address);
            }
        }
    }

    pub(crate) fn invalidate_decompilations(&mut self) {
        self.records.retain(|_, record| {
            if record.decompiled.take().is_some() {
                self.counters.invalidated += 1;
            }
            !record.is_empty()
        });
    }

    pub fn counters(&self) -> StoreCounters {
        self.counters
    }

    pub fn usage(&self) -> StoreUsage {
        self.reap_external();
        let (indexed, indexed_pinned) =
            self.records
                .values()
                .fold((0usize, 0usize), |(total, pinned), record| {
                    let (bytes, held) = record.indexed();
                    (total.saturating_add(bytes), pinned.saturating_add(held))
                });
        let charged = self.ledger.charged().saturating_add(self.metadata());
        StoreUsage {
            budget: self.budget,
            charged,
            indexed,
            pinned: charged
                .saturating_sub(indexed)
                .saturating_add(indexed_pinned),
            uncached: self.uncached.charged(),
            records: self.records.len(),
            preparation: 0,
        }
    }

    fn admission_bytes(
        &self,
        context: &Arc<ProgramContext>,
        value: &impl Retained,
        key_bytes: usize,
    ) -> Option<usize> {
        if self.context.as_ref() != Some(context) {
            return None;
        }
        value
            .retained_bytes()?
            .checked_add(COMPONENT_OVERHEAD)?
            .checked_add(key_bytes)
            .filter(|&bytes| bytes <= self.budget)
    }

    // A new, replaced or touched record is newer than every surviving
    // member of this prefix. Pins and protection can change without
    // updating an age, so recheck both every time. Never skip an eligible
    // older record just because a later one is big enough.
    fn single_victim(&mut self, needed: usize, protect: &[u64]) -> Option<u64> {
        let mut i = 0;
        while i < self.oldest.len() {
            let (age, address) = self.oldest[i];
            let Some(record) = self.records.get(&address).filter(|r| r.used == age) else {
                self.oldest.remove(i);
                continue;
            };
            i += 1;
            if !protect.contains(&address) {
                let (total, pinned) = record.indexed();
                if total > pinned {
                    return (total - pinned >= needed).then_some(address);
                }
            }
        }
        None
    }

    fn evict_at(&mut self, address: u64, needed: usize) {
        let record = self.records.get_mut(&address).expect("current victim");
        let released = record.evict_unpinned(needed);
        if released > 0 {
            self.counters.evicted += 1;
            self.counters.evicted_bytes += released as u64;
        }
        if record.is_empty() {
            self.records.remove(&address);
        }
    }

    /// Evicts least recently used, unprotected, unpinned components until
    /// `bytes` more fit. Pinned components stay: evicting them frees nothing.
    fn make_room(&mut self, bytes: usize, protect: &[u64]) -> bool {
        self.reap_external();
        let Some(limit) = self
            .budget
            .checked_sub(self.metadata())
            .and_then(|n| n.checked_sub(bytes))
        else {
            return false;
        };
        let needed = self.ledger.charged().saturating_sub(limit);
        if needed == 0 {
            return true;
        }
        if let Some(address) = self.single_victim(needed, protect) {
            self.evict_at(address, needed);
            return self.ledger.charged() <= limit;
        }
        // First establish that the request can succeed. A pinned snapshot
        // or a protected foreground view must not flush the rest of the
        // cache for a reservation which will be refused anyway. The owner
        // is the only source of new leases on unpinned records.
        let mut available = 0;
        let mut victims = Vec::with_capacity(self.records.len());
        for (&address, record) in &self.records {
            // Include currently ineligible records in the order. A released
            // save or a navigation can make them the next correct victim.
            victims.push(Reverse((record.used, address)));
            if !protect.contains(&address) {
                let (indexed, pinned) = record.indexed();
                available += indexed - pinned;
            }
        }
        if self.ledger.charged().saturating_sub(limit) > available {
            return false;
        }
        // Heapify once instead of rescanning the entire index per victim.
        let mut victims = BinaryHeap::from(victims);
        self.oldest.clear();
        while let Some(Reverse((age, address))) = victims.pop() {
            let needed = self.ledger.charged().saturating_sub(limit);
            if needed == 0 && self.oldest.len() == EVICTION_WINDOW {
                return true;
            }
            if needed > 0 && !protect.contains(&address) {
                self.evict_at(address, needed);
            }
            if self.oldest.len() < EVICTION_WINDOW && self.records.contains_key(&address) {
                self.oldest.push((age, address));
            }
        }
        self.ledger.charged() <= limit
    }

    /// Charges a displayable result to the uncached-current slot without
    /// storing it. Only the displayed graph and decompilation use this slot.
    pub fn uncached<T: Retained>(&mut self, value: T) -> Shared<T> {
        self.counters.uncached += 1;
        let bytes = value.retained_bytes().unwrap_or(0);
        Stored::charge(value, bytes, &self.uncached)
    }

    fn record(&mut self, address: u64) -> &mut Record<G, D> {
        self.clock += 1;
        let used = self.clock;
        let record = self.records.entry(address).or_insert(Record {
            graph: None,
            decompiled: None,
            used,
        });
        record.used = used;
        record
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Blob(usize);
    impl Retained for Blob {
        fn retained_bytes(&self) -> Option<usize> {
            Some(self.0)
        }
    }

    type Store = ResultStore<Blob, Blob>;

    fn context(signature_state: &str) -> Arc<ProgramContext> {
        Arc::new(ProgramContext {
            listing_state: String::new(),
            debug_state: String::new(),
            binary_sha256: "a".repeat(64),
            engine_fingerprint: "engine",
            signature_fingerprint: "signatures",
            signature_state: signature_state.into(),
            inventory_state: String::new(),
            function_name_state: String::new(),
        })
    }

    fn key(context: &Arc<ProgramContext>, address: u64) -> FunctionKey {
        FunctionKey {
            context: context.clone(),
            address,
        }
    }

    fn code_key(context: &Arc<ProgramContext>, address: u64, locals: &str) -> DecompileKey {
        DecompileKey {
            function: key(context, address),
            local_override_state: locals.into(),
        }
    }

    const UNIT: usize = 1000;
    fn unit() -> usize {
        UNIT + COMPONENT_OVERHEAD
    }

    #[test]
    fn an_instruction_conflict_can_outlive_the_project_save_window() {
        let mut store = Store::new(RESULT_STORE_BUDGET);
        let current = context("one");
        store.set_context(current.clone());
        let limit = crate::project::MAX_SAVED_FUNCTIONS;
        for i in 0..=limit {
            assert!(
                store
                    .admit_graph(
                        &key(&current, i as u64),
                        Blob(UNIT + i),
                        ResultOrigin::Computed,
                        None
                    )
                    .stored()
            );
        }
        let saved = store.snapshot(limit);
        assert!(saved.iter().all(|(address, ..)| *address != 0));
        assert!(store.resident_graphs().any(|graph| graph.0 == UNIT));
    }

    #[test]
    fn shared_metadata_keeps_its_original_charge_through_background_ownership() {
        let mut store = Store::new(20_000);
        assert!(store.set_metadata_bytes(MetadataOwner::LocalNames, 700));
        assert!(store.set_metadata_bytes(MetadataOwner::Linkage, 3000));
        let table = Arc::new(Blob(3000));
        assert!(store.share_metadata(MetadataOwner::Linkage, &table));
        let charged = store.usage().charged;
        assert_eq!(charged, 3700 + COMPONENT_OVERHEAD);
        assert!(store.share_metadata(MetadataOwner::Linkage, &table));
        assert_eq!(store.usage().charged, charged);
        let background = Arc::clone(&table);
        store.clear();
        drop(table);
        assert_eq!(store.usage().charged, 3000 + COMPONENT_OVERHEAD);
        drop(background);
        assert_eq!(store.usage().charged, 0);
    }

    #[test]
    fn transient_reservations_share_the_ledger_and_survive_clear() {
        let mut store = Store::new(10_000);
        let token = store.reserve_transient(1000, &[]).unwrap();
        let charged = store.usage().charged;
        assert!(charged > 1000);
        let held = token.clone();
        assert_eq!(store.usage().charged, charged);
        assert!(store.grow_transient(&token, 2000, &[]));
        assert_eq!(held.bytes(), charged + 2000);
        store.clear();
        assert_eq!(store.usage().charged, charged + 2000);
        assert!(store.reserve_transient(8000, &[]).is_none());
        assert!(!Store::new(10_000).grow_transient(&token, 1, &[]));
        assert!(!store.grow_transient(&token, usize::MAX, &[]));
        drop(token);
        assert_eq!(store.usage().charged, charged + 2000);
        std::thread::spawn(move || drop(held)).join().unwrap();
        assert_eq!(store.usage().charged, 0);
        assert!(store.reserve_transient(8000, &[]).is_some());
    }

    #[test]
    fn continuing_pressure_rechecks_age_protection_and_released_save_pins() {
        let mut store = Store::new(unit() * 5);
        let current = context("one");
        store.set_context(current.clone());
        let add = |store: &mut Store, address, protect| {
            assert!(
                store
                    .admit_graph(
                        &key(&current, address),
                        Blob(UNIT),
                        ResultOrigin::Computed,
                        protect,
                    )
                    .stored()
            );
        };
        let newest = |store: &Store| {
            store
                .snapshot(5)
                .into_iter()
                .map(|row| row.0)
                .collect::<Vec<_>>()
        };
        add(&mut store, 1, None);
        let pinned = store.snapshot(1);
        for address in 2..=5 {
            add(&mut store, address, None);
        }
        add(&mut store, 6, Some(2));
        assert_eq!(newest(&store), [6, 5, 4, 2, 1]);
        drop(pinned);
        add(&mut store, 7, None);
        assert_eq!(newest(&store), [7, 6, 5, 4, 2]);
        assert!(store.lookup(&key(&current, 2), "").graph.is_some());
        store.invalidate(4);
        add(&mut store, 4, None);
        add(&mut store, 8, None);
        assert_eq!(newest(&store), [8, 4, 2, 7, 6]);
        add(&mut store, 9, Some(6));
        assert_eq!(newest(&store), [9, 8, 4, 2, 6]);
        add(&mut store, 10, None);
        assert_eq!(newest(&store), [10, 9, 8, 4, 2]);
        assert_eq!(store.usage().charged, store.usage().budget);
    }

    #[test]
    fn an_infeasible_reservation_preserves_the_working_set() {
        let mut store = Store::new(unit() * 4);
        let current = context("one");
        store.set_context(current.clone());
        for address in 1..=4 {
            store.admit_graph(
                &key(&current, address),
                Blob(UNIT),
                ResultOrigin::Computed,
                None,
            );
        }
        let pinned = store.lookup(&key(&current, 1), "").graph.unwrap();
        // Two eligible entries cannot cover this request including its header.
        assert!(store.reserve_transient(unit() * 2, &[4]).is_none());
        assert_eq!(store.counters().evicted, 0);
        for address in 1..=4 {
            assert!(store.lookup(&key(&current, address), "").graph.is_some());
        }
        let lease = store.reserve_transient(unit(), &[4]).unwrap();
        assert!(store.lookup(&key(&current, 2), "").graph.is_none());
        assert!(store.lookup(&key(&current, 3), "").graph.is_none());
        assert!(store.lookup(&key(&current, 4), "").graph.is_some());
        assert!(store.usage().charged <= store.usage().budget);
        drop((lease, pinned));
    }

    #[test]
    fn a_small_reservation_keeps_the_graph_at_the_oldest_address() {
        let mut store = Store::new(unit() * 2);
        let current = context("one");
        store.set_context(current.clone());
        store.admit_graph(&key(&current, 1), Blob(UNIT), ResultOrigin::Computed, None);
        store.admit_decompilation(
            &code_key(&current, 1, ""),
            Blob(UNIT),
            ResultOrigin::Computed,
            None,
        );
        let _lease = store.reserve_transient(100, &[]).unwrap();
        let hit = store.lookup(&key(&current, 1), "");
        assert!(hit.graph.is_some());
        assert!(hit.decompiled.is_none());
        assert_eq!(store.counters().evicted_bytes, unit() as u64);
    }

    #[test]
    fn transient_admission_cannot_evict_pinned_results() {
        let mut store = Store::new(unit() * 2);
        let current = context("one");
        store.set_context(current.clone());
        let pinned = store
            .admit_graph(&key(&current, 1), Blob(UNIT), ResultOrigin::Computed, None)
            .into_shared();
        assert!(store.reserve_transient(unit() * 2, &[]).is_none());
        drop(pinned);
        assert!(store.reserve_transient(unit(), &[]).is_some());
    }

    #[test]
    fn listing_edits_preserve_unaffected_leases_and_provenance_but_drop_consumers_code() {
        let mut store = Store::new(RESULT_STORE_BUDGET);
        let old = context("one");
        store.set_context(old.clone());
        for entry in [0x10, 0x20, 0x30] {
            store.admit_graph(&key(&old, entry), Blob(UNIT), ResultOrigin::Computed, None);
            store.admit_decompilation(
                &code_key(&old, entry, "name"),
                Blob(UNIT),
                ResultOrigin::Saved,
                None,
            );
        }
        let pinned = store.lookup(&key(&old, 0x30), "name");
        let edited = Arc::new(ProgramContext {
            listing_state: "edit".into(),
            inventory_state: "new function".into(),
            ..(*old).clone()
        });
        let mut impact = crate::listing_edits::Impact::default();
        impact.graphs.insert(0x10);
        impact.consumers.insert(0x20);
        store.listing_edited(edited.clone(), &impact);
        assert!(store.lookup(&key(&old, 0x30), "name").graph.is_none());
        let removed = store.lookup(&key(&edited, 0x10), "name");
        assert!(removed.graph.is_none() && removed.decompiled.is_none());
        let caller = store.lookup(&key(&edited, 0x20), "name");
        assert!(caller.graph.is_some() && caller.decompiled.is_none());
        let unchanged = store.lookup(&key(&edited, 0x30), "name");
        assert!(Arc::ptr_eq(
            &pinned.graph.unwrap().0,
            &unchanged.graph.unwrap().0
        ));
        let (code, origin) = unchanged.decompiled.unwrap();
        assert_eq!(origin, ResultOrigin::Saved);
        assert!(Arc::ptr_eq(&pinned.decompiled.unwrap().0, &code));
        let other = context("changed signature");
        store.listing_edited(other.clone(), &Default::default());
        assert!(store.lookup(&key(&other, 0x30), "name").graph.is_none());
    }

    #[test]
    fn hits_require_the_exact_context_and_local_override_state() {
        let mut store = Store::new(RESULT_STORE_BUDGET);
        let current = context("one");
        store.set_context(current.clone());
        assert!(
            store
                .admit_graph(
                    &key(&current, 0x10),
                    Blob(UNIT),
                    ResultOrigin::Computed,
                    None
                )
                .stored()
        );
        assert!(
            store
                .admit_decompilation(
                    &code_key(&current, 0x10, "locals-a"),
                    Blob(UNIT),
                    ResultOrigin::Saved,
                    None,
                )
                .stored()
        );
        let hit = store.lookup(&key(&current, 0x10), "locals-a");
        assert!(hit.graph.is_some());
        assert_eq!(hit.decompiled.map(|code| code.1), Some(ResultOrigin::Saved));
        // A different local-override state is a partial hit, never stale text.
        let partial = store.lookup(&key(&current, 0x10), "locals-b");
        assert!(partial.graph.is_some() && partial.decompiled.is_none());
        drop((hit.graph, partial));
        // A structurally equal but separately built context still matches.
        assert!(
            store
                .lookup(&key(&context("one"), 0x10), "locals-a")
                .graph
                .is_some()
        );
        assert!(
            store
                .lookup(&key(&context("two"), 0x10), "locals-a")
                .graph
                .is_none()
        );
        // Results computed under another context are never admitted.
        let stale = context("old");
        assert!(
            !store
                .admit_graph(&key(&stale, 0x20), Blob(UNIT), ResultOrigin::Computed, None)
                .stored()
        );
        assert!(store.set_context(context("two")));
        assert!(
            store
                .lookup(&key(&context("two"), 0x10), "locals-a")
                .graph
                .is_none()
        );
        assert_eq!(store.usage().charged, 0);
    }

    #[test]
    fn eviction_is_lru_and_never_exceeds_the_budget_with_snapshots() {
        let mut store = Store::new(unit() * 3);
        let current = context("");
        store.set_context(current.clone());
        for address in 1..=3 {
            store.admit_graph(
                &key(&current, address),
                Blob(UNIT),
                ResultOrigin::Computed,
                None,
            );
        }
        // Touch 1 so 2 is the least recently used.
        store.lookup(&key(&current, 1), "");
        // A snapshot of 3 pins it; repeated snapshots do not add charges.
        let pinned = store.lookup(&key(&current, 3), "").graph.unwrap().0;
        let again = store.lookup(&key(&current, 3), "").graph.unwrap().0;
        assert_eq!(store.usage().charged, unit() * 3);
        // A tooltip on the least-recently used function must not evict another.
        assert!(
            store
                .preview(&key(&current, 2), "")
                .unwrap()
                .graph
                .is_some()
        );
        assert!(store.preview(&key(&context("other"), 2), "").is_none());
        store.admit_graph(&key(&current, 4), Blob(UNIT), ResultOrigin::Computed, None);
        assert!(store.lookup(&key(&current, 2), "").graph.is_none());
        assert!(store.lookup(&key(&current, 1), "").graph.is_some());
        assert!(store.usage().charged <= store.usage().budget);
        // Invalidating a pinned result removes it from the index, but its
        // charge remains until the last snapshot drops.
        store.invalidate(3);
        assert!(store.lookup(&key(&current, 3), "").graph.is_none());
        assert_eq!(store.usage().charged, unit() * 3);
        assert_eq!(store.usage().pinned, unit());
        // With 3 still pinned, admitting two more evicts the unpinned ones
        // rather than exceeding the budget.
        store.admit_graph(&key(&current, 5), Blob(UNIT), ResultOrigin::Computed, None);
        store.admit_graph(&key(&current, 6), Blob(UNIT), ResultOrigin::Computed, None);
        assert!(store.usage().charged <= store.usage().budget);
        drop((pinned, again));
        assert_eq!(store.usage().charged, unit() * 2);
        assert_eq!(store.counters().evicted, 3);
    }

    #[test]
    fn pinned_results_defer_admission_to_the_uncached_slot() {
        let mut store = Store::new(unit() * 2);
        let current = context("");
        store.set_context(current.clone());
        let first = store
            .admit_graph(&key(&current, 1), Blob(UNIT), ResultOrigin::Computed, None)
            .into_shared();
        let second = store
            .admit_graph(&key(&current, 2), Blob(UNIT), ResultOrigin::Computed, None)
            .into_shared();
        let third = store.admit_graph(
            &key(&current, 3),
            Blob(UNIT),
            ResultOrigin::Computed,
            Some(2),
        );
        assert!(!third.stored());
        let usage = store.usage();
        assert_eq!((usage.charged, usage.uncached), (unit() * 2, UNIT));
        drop(third);
        assert_eq!(store.usage().uncached, 0);
        // An oversized payload is displayable but never stored.
        assert!(
            !store
                .admit_graph(
                    &key(&current, 4),
                    Blob(usize::MAX),
                    ResultOrigin::Computed,
                    None
                )
                .stored()
        );
        drop((first, second));
        assert!(
            store
                .admit_graph(&key(&current, 3), Blob(UNIT), ResultOrigin::Computed, None)
                .stored()
        );
    }

    #[test]
    fn local_edits_and_refresh_invalidate_only_their_components() {
        let mut store = Store::new(RESULT_STORE_BUDGET);
        let current = context("");
        store.set_context(current.clone());
        for address in [1, 2] {
            store.admit_graph(
                &key(&current, address),
                Blob(1),
                ResultOrigin::Computed,
                None,
            );
            store.admit_decompilation(
                &code_key(&current, address, ""),
                Blob(1),
                ResultOrigin::Computed,
                None,
            );
        }
        store.invalidate_decompilation(1);
        let one = store.lookup(&key(&current, 1), "");
        assert!(one.graph.is_some() && one.decompiled.is_none());
        let two = store.lookup(&key(&current, 2), "");
        assert!(two.graph.is_some() && two.decompiled.is_some());
        store.invalidate(2);
        let two = store.lookup(&key(&current, 2), "");
        assert!(two.graph.is_none() && two.decompiled.is_none());
        store.clear();
        assert!(store.context().is_none());
        assert!(store.lookup(&key(&current, 1), "").graph.is_none());
    }

    #[test]
    fn retained_publications_remain_charged_until_the_save_snapshot_drops() {
        let mut store = Store::new(RESULT_STORE_BUDGET);
        let saved = Arc::new(Blob(2000));
        let index = Arc::new(Blob(1000));
        assert!(store.retain_publication(&saved, &index, &[]));
        let charged = store.usage().charged;
        assert!(store.retain_publication(&saved, &index, &[]));
        assert_eq!(store.usage().charged, charged);
        drop(index);
        assert_eq!(store.usage().charged, 2000 + COMPONENT_OVERHEAD);
        drop(saved);
        assert_eq!(store.usage().charged, 0);
        assert!(!store.retain_publication(
            &Arc::new(Blob(RESULT_STORE_BUDGET)),
            &Arc::new(Blob(1)),
            &[]
        ));
        assert_eq!(store.usage().charged, 0);
    }
    #[test]
    fn publication_pressure_keeps_old_evidence_until_save_pins_release() {
        let mut store = Store::new(unit() * 2);
        let old = Arc::new(Blob(UNIT));
        let index = Arc::new(Blob(UNIT));
        assert!(store.retain_publication(&old, &index, &[]));
        let save = old.clone();
        let new = Arc::new(Blob(UNIT));
        let new_index = Arc::new(Blob(UNIT));
        assert!(!store.can_replace_publication(&new, &new_index, (&old, &index), 1, &[]));
        assert_eq!(store.usage().charged, store.usage().budget);
        drop(save);
        assert!(store.can_replace_publication(&new, &new_index, (&old, &index), 1, &[]));
        drop((old, index));
        assert!(store.retain_publication(&new, &new_index, &[]));
        assert_eq!(store.usage().charged, store.usage().budget);
    }
    #[test]
    fn a_type_edit_keeps_saved_and_computed_graphs_but_forgets_all_pseudocode() {
        let mut store = Store::new(RESULT_STORE_BUDGET);
        let current = context("");
        store.set_context(current.clone());
        for (address, origin) in [(1, ResultOrigin::Saved), (2, ResultOrigin::Computed)] {
            store.admit_graph(&key(&current, address), Blob(UNIT), origin, None);
            store.admit_decompilation(&code_key(&current, address, ""), Blob(UNIT), origin, None);
        }
        store.admit_decompilation(
            &code_key(&current, 3, ""),
            Blob(UNIT),
            ResultOrigin::Saved,
            None,
        );
        let pinned = store.lookup(&key(&current, 2), "");
        store.invalidate_decompilations();
        assert_eq!(store.counters().invalidated, 3);
        for address in 1..=3 {
            let hit = store.lookup(&key(&current, address), "");
            assert!(hit.decompiled.is_none());
            assert_eq!(hit.graph.is_some(), address != 3);
        }
        assert!(pinned.decompiled.is_some());
        let charged = store.usage().charged;
        drop(pinned);
        assert!(store.usage().charged < charged);
    }

    #[test]
    fn a_debug_context_change_makes_prior_pseudocode_unreachable() {
        let mut store = Store::new(unit() * 4);
        let original = context("");
        store.set_context(original.clone());
        store.admit_decompilation(
            &code_key(&original, 0x10, ""),
            Blob(UNIT),
            ResultOrigin::Saved,
            None,
        );
        assert!(store.lookup(&key(&original, 0x10), "").decompiled.is_some());
        let mut changed = (*original).clone();
        changed.debug_state = "debug-v2".into();
        let changed = Arc::new(changed);
        store.set_context(changed.clone());
        assert!(store.lookup(&key(&changed, 0x10), "").decompiled.is_none());
    }
}
