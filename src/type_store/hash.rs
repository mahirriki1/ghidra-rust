//! Canonical content hashes.
//!
//! A record's hash covers its displayed name and layout-relevant content
//! (kind, packing, alignment attributes, tags, fields in order, enumerators,
//! signatures) plus the hashes of every record it references (Merkle).
//! Identity, category, revision, origin, comments and conflict provenance
//! are excluded. Archive references contribute their slot and key only, so
//! callers must bind the archive's identity separately.
//!
//! Reference cycles, which only pointers allow, form strongly connected
//! components. Each component is hashed as a whole, independently of how
//! its identities were allocated: members are grouped into the coarsest
//! classes that their content and ordered internal edges cannot tell
//! apart (deterministic partition refinement), the classes are numbered by
//! a procedure that only looks at content and structure, and each record
//! hashes the component plus its class number. Isomorphic graphs therefore
//! hash equally across insertion order, deleted-ID gaps, category moves and
//! independent imports; indistinguishable members share a hash.
//!
//! Cost of refining one component of `n` records and `E` internal edges:
//! the counted events (splitter pops plus gathered incoming edges, see
//! [`refine`]) are at most `2n + E(⌊log₂ n⌋ + 1)`. Memory is
//! O(n + E log(n+1)) plus the signatures. A split retains the old block's
//! capacity and allocates slots for the moved members, each charged to a
//! gathered edge. On top of the counted events come comparison sorts: the
//! initial signatures are sorted once (O(n log n) comparisons, each up to
//! a signature's length), and each pop sorts the `k` edges it gathered and
//! the sources of each label
//! run (O(k log k)), and each block entering or leaving the work set costs
//! O(log n). Time is therefore O(E log n · log E + n log n) comparisons
//! plus signature comparison bytes; only the event count is checked by
//! the tests.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use sha2::{Digest, Sha256};

use super::{Alignment, FunctionShape, Kind, Packing, Ty, TypeId, TypeRecord, TypeRef, TypeStore};

/// Content hash per record.
pub(super) type Hashes = BTreeMap<TypeId, [u8; 32]>;

pub(super) fn content_hashes(store: &TypeStore) -> Result<Hashes, String> {
    content_hashes_with_work(store).map(|(hashes, _, _)| hashes)
}

/// [`content_hashes`] plus the refinement work done over all components
/// and the number of internal (same-component) edges, for bound checks.
pub(super) fn content_hashes_with_work(
    store: &TypeStore,
) -> Result<(Hashes, usize, usize), String> {
    hash_records(store, None)
}

impl TypeStore {
    /// Compare the graphs by logical name. An import can keep some project
    /// definitions instead of copying the incoming ones. Treat these as
    /// terminal edges with their already-computed destination hashes.
    pub(crate) fn import_hashes(&self, retained: &Hashes) -> Result<Hashes, String> {
        hash_records(self, Some(retained)).map(|(hashes, _, _)| hashes)
    }
}

fn hash_records(
    store: &TypeStore,
    retained: Option<&Hashes>,
) -> Result<(Hashes, usize, usize), String> {
    let mut work = 0usize;
    let mut internal_edges = 0usize;
    let ids: Vec<TypeId> = store
        .records
        .keys()
        .copied()
        .filter(|id| !retained.is_some_and(|map| map.contains_key(id)))
        .collect();
    let index: HashMap<TypeId, usize> = ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let mut edges = Vec::with_capacity(ids.len());
    for id in &ids {
        let record = &store.records[id];
        let mut out = BTreeSet::new();
        let mut missing = None;
        super::for_each_ref(&record.kind, &mut |r| {
            if let TypeRef::User(id) = r {
                match index.get(&id) {
                    Some(i) => {
                        out.insert(*i);
                    }
                    None if retained.is_some_and(|map| map.contains_key(&id)) => (),
                    None => missing = Some(id),
                }
            }
        });
        if let Some(id) = missing {
            return Err(format!("{} refers to unknown type {}", record.name, id.0));
        }
        edges.push(out.into_iter().collect::<Vec<_>>());
    }
    let mut hashes: Vec<Option<[u8; 32]>> = vec![None; ids.len()];
    for members in strongly_connected(&edges) {
        let position: HashMap<usize, usize> =
            members.iter().enumerate().map(|(k, i)| (*i, k)).collect();
        let mut signatures = Vec::with_capacity(members.len());
        let mut targets = Vec::with_capacity(members.len());
        for &i in &members {
            let mut enc = Encoder::default();
            let mut internal = Vec::new();
            enc.record(
                &store.records[&ids[i]],
                retained.is_some(),
                &mut |r| match r {
                    TypeRef::User(id) => {
                        if let Some(&hash) = retained.and_then(|map| map.get(&id)) {
                            return RefCode::External(hash);
                        }
                        let target = index[&id];
                        match position.get(&target) {
                            Some(k) => {
                                internal.push(*k);
                                RefCode::Internal
                            }
                            None => RefCode::External(
                                hashes[target].expect("callee components are hashed first"),
                            ),
                        }
                    }
                    other => RefCode::Plain(other),
                },
            );
            signatures.push(enc.0);
            targets.push(internal);
        }
        internal_edges += targets.iter().map(Vec::len).sum::<usize>();
        let (class, done) = refine(&signatures, &targets);
        work += done;
        let classes = class.iter().max().map_or(0, |c| c + 1);
        // One representative and the multiplicity of every class.
        let mut representative = vec![usize::MAX; classes];
        let mut multiplicity = vec![0u32; classes];
        for (k, &c) in class.iter().enumerate() {
            if representative[c] == usize::MAX {
                representative[c] = k;
            }
            multiplicity[c] += 1;
        }
        let mut scc = Sha256::new();
        scc.update(b"ghidra-rust/type-store/scc/v3\0");
        scc.update((classes as u32).to_le_bytes());
        for c in 0..classes {
            let k = representative[c];
            scc.update(multiplicity[c].to_le_bytes());
            scc.update((signatures[k].len() as u64).to_le_bytes());
            scc.update(&signatures[k]);
            scc.update((targets[k].len() as u32).to_le_bytes());
            for &t in &targets[k] {
                scc.update((class[t] as u32).to_le_bytes());
            }
        }
        let scc: [u8; 32] = scc.finalize().into();
        for (k, &i) in members.iter().enumerate() {
            let mut h = Sha256::new();
            h.update(b"ghidra-rust/type-store/record/v3\0");
            h.update(scc);
            h.update((class[k] as u32).to_le_bytes());
            hashes[i] = Some(h.finalize().into());
        }
    }
    let mut hashes: Hashes = ids
        .into_iter()
        .zip(hashes)
        .map(|(id, h)| (id, h.expect("every record is in a component")))
        .collect();
    if let Some(retained) = retained {
        hashes.extend(retained);
    }
    Ok((hashes, work, internal_edges))
}

/// The coarsest partition of the nodes that respects their signatures and
/// is stable under ordered internal edges (`targets[n][j]` is the `j`th
/// internal edge of `n`), by Hopcroft-style refinement with whole blocks as
/// splitters. Popping a splitter gathers the labelled edges into all of its
/// members and splits by each label in ascending order, so no per-label
/// work item exists. Class numbers depend only on signatures and structure:
/// initial classes are numbered in signature order, splitters are taken in
/// class order, touched classes are split in class order, the part reaching
/// the splitter becomes the next class number, and an equal-size choice
/// keeps the lower number. Nodes sharing a signature share an edge count,
/// because the signature encodes a placeholder per internal edge.
///
/// Also returns the counted events (splitters popped plus labelled edges
/// gathered), at most `2n + E(⌊log₂ n⌋ + 1)` for `E` edges: a node's edges
/// are gathered only when a block holding it is popped, and every later
/// such block is at most half the size of the previous one. The sorts and
/// ordered-set updates each event entails are not counted; the module
/// documentation gives their cost.
pub(super) fn refine(signatures: &[Vec<u8>], targets: &[Vec<usize>]) -> (Vec<usize>, usize) {
    let n = signatures.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|a, b| signatures[*a].cmp(&signatures[*b]));
    let mut block_of = vec![0; n];
    let mut blocks: Vec<Vec<usize>> = Vec::new();
    let mut slot = vec![0; n];
    for (k, &node) in order.iter().enumerate() {
        if k == 0 || signatures[order[k - 1]] != signatures[node] {
            blocks.push(Vec::new());
        }
        let b = blocks.len() - 1;
        block_of[node] = b;
        slot[node] = blocks[b].len();
        blocks[b].push(node);
    }
    if blocks.len() == n || targets.iter().all(Vec::is_empty) {
        return (block_of, 0);
    }
    // Reverse edges by target.
    let mut reverse: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n];
    for (source, out) in targets.iter().enumerate() {
        for (label, &target) in out.iter().enumerate() {
            reverse[target].push((label, source));
        }
    }
    let mut work: BTreeSet<usize> = (0..blocks.len()).collect();
    let mut done = 0usize;
    let mut marked = vec![false; n];
    let mut incoming: Vec<(usize, usize)> = Vec::new();
    let mut reaching = Vec::new();
    while let Some(splitter) = work.pop_first() {
        done += 1;
        // A snapshot: the splitter may itself split below, and the
        // partition must end stable against the whole popped set.
        incoming.clear();
        for &target in &blocks[splitter] {
            incoming.extend_from_slice(&reverse[target]);
        }
        done += incoming.len();
        incoming.sort_unstable();
        for run in incoming.chunk_by(|a, b| a.0 == b.0) {
            reaching.clear();
            for &(_, source) in run {
                if !marked[source] {
                    marked[source] = true;
                    reaching.push(source);
                }
            }
            reaching.sort_unstable_by_key(|s| block_of[*s]);
            let mut start = 0;
            while start < reaching.len() {
                let y = block_of[reaching[start]];
                let mut end = start + 1;
                while end < reaching.len() && block_of[reaching[end]] == y {
                    end += 1;
                }
                if end - start < blocks[y].len() {
                    let z = blocks.len();
                    let mut moved = Vec::with_capacity(end - start);
                    for &node in &reaching[start..end] {
                        let at = slot[node];
                        blocks[y].swap_remove(at);
                        if let Some(&other) = blocks[y].get(at) {
                            slot[other] = at;
                        }
                        block_of[node] = z;
                        slot[node] = moved.len();
                        moved.push(node);
                    }
                    blocks.push(moved);
                    if work.contains(&y) || blocks[z].len() < blocks[y].len() {
                        work.insert(z);
                    } else {
                        work.insert(y);
                    }
                }
                start = end;
            }
            for &node in &reaching {
                marked[node] = false;
            }
        }
    }
    (block_of, done)
}

enum RefCode {
    Plain(TypeRef),
    /// An edge to a member of the same component; its target enters
    /// through the class structure, not the signature.
    Internal,
    External([u8; 32]),
}

#[derive(Default)]
struct Encoder(Vec<u8>);

impl Encoder {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes());
    }
    fn align(&mut self, align: Option<u32>) {
        match align {
            None => self.u8(0),
            Some(n) => {
                self.u8(1);
                self.u32(n);
            }
        }
    }

    fn reference(&mut self, code: RefCode) {
        match code {
            RefCode::Plain(TypeRef::Builtin(b)) => {
                self.u8(0);
                self.u8(b as u8);
            }
            RefCode::Internal => self.u8(1),
            RefCode::External(hash) => {
                self.u8(2);
                self.0.extend_from_slice(&hash);
            }
            RefCode::Plain(TypeRef::Archive(a)) => {
                self.u8(3);
                self.0.extend_from_slice(&a.slot.to_le_bytes());
                self.u64(a.key);
            }
            RefCode::Plain(TypeRef::User(_)) => {
                unreachable!("user references are resolved to codes")
            }
        }
    }

    fn ty(&mut self, ty: &Ty, refs: &mut dyn FnMut(TypeRef) -> RefCode) {
        match ty {
            Ty::Ref(r) => {
                self.u8(0);
                self.reference(refs(*r));
            }
            Ty::Pointer { to, size } => {
                self.u8(1);
                self.u8(size.unwrap_or(0));
                self.ty(to, refs);
            }
            Ty::Array { element, count } => {
                self.u8(2);
                self.u32(*count);
                self.ty(element, refs);
            }
            Ty::Function(shape) => {
                self.u8(3);
                self.shape(shape, refs);
            }
        }
    }

    fn shape(&mut self, shape: &FunctionShape, refs: &mut dyn FnMut(TypeRef) -> RefCode) {
        self.ty(&shape.ret, refs);
        self.u32(shape.params.len() as u32);
        for p in &shape.params {
            self.str(&p.name);
            self.ty(&p.ty, refs);
        }
        self.u8(u8::from(shape.varargs));
        self.u8(shape.convention as u8);
    }

    fn record(
        &mut self,
        record: &TypeRecord,
        logical: bool,
        refs: &mut dyn FnMut(TypeRef) -> RefCode,
    ) {
        self.str(if logical {
            record.logical_name()
        } else {
            &record.name
        });
        match &record.kind {
            Kind::Struct(c) | Kind::Union(c) => {
                self.u8(if matches!(record.kind, Kind::Struct(_)) {
                    0
                } else {
                    1
                });
                let explicit = c.packing == Packing::Disabled;
                match c.packing {
                    Packing::Disabled => self.u8(0),
                    Packing::Default => self.u8(1),
                    Packing::Value(n) => {
                        self.u8(2);
                        self.u8(n);
                    }
                    Packing::GnuPacked => self.u8(3),
                }
                match c.alignment {
                    Alignment::Default => self.u8(0),
                    Alignment::Machine => self.u8(1),
                    Alignment::Explicit(n) => {
                        self.u8(2);
                        self.u32(n);
                    }
                }
                self.u32(c.align_floor);
                self.u32(if explicit { c.size } else { 0 });
                self.u32(c.fields.len() as u32);
                for f in &c.fields {
                    self.str(&f.name);
                    self.ty(&f.ty, refs);
                    match f.bits {
                        None => self.u8(0),
                        Some(bits) => {
                            self.u8(1);
                            self.u8(bits.width);
                            self.u8(if explicit { bits.first } else { 0 });
                        }
                    }
                    self.u32(if explicit { f.offset } else { 0 });
                    self.align(f.align);
                }
            }
            Kind::Enum {
                size,
                signed,
                values,
            } => {
                self.u8(2);
                self.u8(*size);
                self.u8(u8::from(*signed));
                self.u32(values.len() as u32);
                for v in values {
                    self.str(&v.name);
                    self.u64(v.value as u64);
                }
            }
            Kind::Typedef(td) => {
                self.u8(3);
                self.ty(&td.ty, refs);
                self.align(td.align);
            }
            Kind::FunctionDef(shape) => {
                self.u8(4);
                self.shape(shape, refs);
            }
            Kind::Opaque(tag) => {
                self.u8(5);
                self.u8(*tag as u8);
            }
        }
    }
}

/// Tarjan's algorithm without recursion. Components come out callees first.
fn strongly_connected(edges: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct State {
        index: Vec<usize>,
        low: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        work: Vec<(usize, usize)>,
        next: usize,
    }
    impl State {
        fn enter(&mut self, v: usize) {
            self.index[v] = self.next;
            self.low[v] = self.next;
            self.next += 1;
            self.stack.push(v);
            self.on_stack[v] = true;
            self.work.push((v, 0));
        }
    }
    let n = edges.len();
    let mut t = State {
        index: vec![usize::MAX; n],
        low: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        work: Vec::new(),
        next: 0,
    };
    let mut out = Vec::new();
    for root in 0..n {
        if t.index[root] != usize::MAX {
            continue;
        }
        t.enter(root);
        while let Some(&(v, e)) = t.work.last() {
            if let Some(&w) = edges[v].get(e) {
                t.work.last_mut().expect("work item").1 += 1;
                if t.index[w] == usize::MAX {
                    t.enter(w);
                } else if t.on_stack[w] {
                    t.low[v] = t.low[v].min(t.index[w]);
                }
                continue;
            }
            t.work.pop();
            if let Some(&(parent, _)) = t.work.last() {
                t.low[parent] = t.low[parent].min(t.low[v]);
            }
            if t.low[v] == t.index[v] {
                let mut scc = Vec::new();
                loop {
                    let w = t.stack.pop().expect("tarjan stack");
                    t.on_stack[w] = false;
                    scc.push(w);
                    if w == v {
                        break;
                    }
                }
                out.push(scc);
            }
        }
    }
    out
}
