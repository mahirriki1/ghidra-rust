//! Checked resolution and layout evaluation.
//!
//! [`Resolver`] is the one immutable view through which every reference is
//! resolved: user IDs against the store itself, archive references through
//! the store's overrides and then the supplied [`ArchiveSource`]. An
//! archive can never stand in for a user record.
//!
//! [`Layouts`] validates the whole reachable closure of a request before it
//! returns anything: every record any type edge reaches (pointers, aliases
//! and nested function shapes included) gets the same content checks,
//! wherever it came from, and then the contextual checks (layout, alias
//! classification, arrays, signatures). Layouts are computed with an
//! explicit heap worklist, so nesting depth costs heap, not stack.

use std::collections::{HashMap, HashSet, VecDeque, hash_map::Entry};
use std::rc::Rc;

use super::layout::{self, AlignFloor, CompositeLayout, Member};
use super::*;

/// Read-only archive records (DWARF now, PDB later), keyed by archive
/// reference. Records it returns are untrusted and validated before use.
/// Importers that build them must bound type-expression depth while they
/// build (see [`Ty`]): validation rejects deep values but cannot make
/// dropping them iterative.
pub trait ArchiveSource {
    fn archive(&self, r: ArchiveRef) -> Option<&TypeRecord>;
}

/// No archives: every archive reference is unavailable.
pub struct NoArchives;

impl ArchiveSource for NoArchives {
    fn archive(&self, _: ArchiveRef) -> Option<&TypeRecord> {
        None
    }
}

/// Resolves references for one immutable store/archive/override snapshot.
#[derive(Clone, Copy)]
pub struct Resolver<'a> {
    store: &'a TypeStore,
    archives: &'a dyn ArchiveSource,
}

impl<'a> Resolver<'a> {
    pub fn new(store: &'a TypeStore, archives: &'a dyn ArchiveSource) -> Resolver<'a> {
        Resolver { store, archives }
    }

    pub fn store(&self) -> &'a TypeStore {
        self.store
    }

    /// The record `r` names and its resolved reference: an overridden
    /// archive type resolves to the user record that replaces it. `None`
    /// for built-ins and missing records.
    pub fn resolve(&self, r: TypeRef) -> Option<(TypeRef, &'a TypeRecord)> {
        match r {
            TypeRef::Builtin(_) => None,
            TypeRef::User(id) => self.store.get(id).map(|record| (r, record)),
            TypeRef::Archive(a) => match self.store.overriding(a) {
                Some(id) => self.store.get(id).map(|record| (TypeRef::User(id), record)),
                None => self.archives.archive(a).map(|record| (r, record)),
            },
        }
    }
}

fn missing(r: TypeRef) -> String {
    match r {
        TypeRef::Archive(a) => {
            format!("refers to unavailable archive type {}:{:#x}", a.slot, a.key)
        }
        TypeRef::User(id) => format!("refers to an unknown type {}", id.0),
        TypeRef::Builtin(b) => format!("{} is not a record", b.name()),
    }
}

/// The layout of one record. Composite `members` has exactly one slot per
/// field, in field order; it is empty for other records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordLayout {
    pub layout: Layout,
    /// `None` exactly for zero-width bitfields: they own no storage, and
    /// where a compiler reports them is not part of this API.
    pub members: Vec<Option<Placement>>,
    /// The alignment `#pragma pack` in an enclosing MSVC record cannot
    /// lower, conveyed by this type and anything it holds by value. 1 if
    /// none, and always 1 for GNU ABIs. Computed for computed records;
    /// stored ([`Composite::align_floor`]) for explicit layouts.
    pub align_floor: u32,
    /// A struct with a flexible array member, or a union holding one
    /// (possibly through other unions or aliases). Such a type may not be
    /// an array element or a by-value struct member.
    pub flexible: bool,
}

/// What a resolved record is, after typedefs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Void,
    Function,
    /// An opaque record or an alias of one.
    Incomplete,
    /// A complete object type; `array` for (aliases of) array types.
    Object {
        array: bool,
    },
}

/// An integer or enum bitfield base after typedefs.
#[derive(Clone, Copy, Debug)]
struct BitBase {
    layout: Layout,
    is_bool: bool,
    /// Reached through a typedef with its own alignment attribute.
    aligned: bool,
}

#[derive(Debug)]
struct Info<'a> {
    class: Class,
    record: Option<Rc<RecordLayout>>,
    bit_base: Option<BitBase>,
    /// By-value nesting height of named records (1 = no records inside).
    height: usize,
    /// Validated member names of a composite or an alias of one.
    names: Option<MemberNames<'a>>,
}

/// A complete object type's layout properties.
#[derive(Clone, Copy, Debug)]
struct Obj {
    layout: Layout,
    floor: u32,
    flexible: bool,
}

/// An error and the record it belongs to, if any.
#[derive(Clone, Debug)]
struct Fault {
    at: Option<TypeRef>,
    message: Rc<str>,
}

fn fault(message: impl Into<String>) -> Fault {
    Fault {
        at: None,
        message: message.into().into(),
    }
}

type Res<T> = Result<T, Fault>;

type MemberNames<'a> = Rc<MemberNamespace<'a>>;

#[derive(Debug)]
struct MemberNamespace<'a> {
    direct: Vec<&'a Field>,
    promoted: Vec<MemberNames<'a>>,
    count: usize,
}

impl<'a> MemberNamespace<'a> {
    fn append_fields(&self, fields: &mut Vec<&'a Field>) {
        fields.extend_from_slice(&self.direct);
        // Each child is a by-value dependency, so depth is bounded by
        // MAX_NESTING. Single-child wrappers share the child's namespace.
        for child in &self.promoted {
            child.append_fields(fields);
        }
    }
}

enum Slot<'a> {
    Visiting,
    Done(Res<Rc<Info<'a>>>),
}

struct Frame<'a> {
    r: TypeRef,
    record: &'a TypeRecord,
    /// Records this one holds by value, resolved, in first-use order.
    deps: Vec<TypeRef>,
    next: usize,
    /// A dependency found on the stack: a by-value cycle.
    cycle: Option<TypeRef>,
}

/// Validation and layout for one ABI and one resolution snapshot. Results
/// are cached for the life of the value; every cached result is a property
/// of its record alone.
///
/// The two archive budgets, [`MAX_TYPE_RECORDS`] distinct archive records
/// and [`MAX_EXTERNAL_WORK`] examined archive type-expression nodes, are
/// shared by every request on one value and never reset.
///
/// - A new archive key is admitted (counted) only while neither budget is
///   spent, and only after both are checked, so a refused admission leaves
///   no trace. The work budget is spent once the debited nodes reach it.
/// - Nodes are debited as the content check walks them, before each is
///   examined, also for a record that then fails; a walk that runs out
///   stops there and fails its record.
/// - Admitted keys whose content check has not run yet (keys a failed
///   request discovered but did not reach) hold a count slot only. Once the
///   work budget is spent, no further archive record is content-checked,
///   so such a key, however small, fails like a new one.
///
/// Requests whose archive records have all passed their content checks,
/// and requests that reach no archive record, can still succeed after
/// either budget is spent. Both limits are sticky, so an edge refused
/// admission or a record refused content checks can never be retried
/// successfully in the same evaluator.
pub struct Layouts<'a> {
    view: Resolver<'a>,
    org: &'static DataOrganization,
    local: HashMap<TypeRef, Res<()>>,
    infos: HashMap<TypeRef, Slot<'a>>,
    context: HashMap<TypeRef, Res<()>>,
    /// Resolved, admitted edges of records whose closure is still unknown.
    edges: HashMap<TypeRef, Rc<[TypeRef]>>,
    /// Definitive results of validating whole closures.
    closures: HashMap<TypeRef, Res<()>>,
    /// Archive records admitted, against [`MAX_TYPE_RECORDS`].
    counted: HashSet<TypeRef>,
    /// Archive type nodes examined, against `work_budget`.
    work: usize,
    /// [`MAX_EXTERNAL_WORK`], reduced only by tests.
    work_budget: usize,
}

/// The floor an explicit request leaves under `#pragma pack` on MS ABIs.
fn request_floor(policy: AlignFloor, request: Option<u32>) -> u32 {
    match (policy, request) {
        (AlignFloor::WholeType | AlignFloor::Request, Some(n)) => n,
        _ => 1,
    }
}

/// Admits an archive record against the evaluator's [`MAX_TYPE_RECORDS`]
/// budget and its sticky work state, checking both before recording.
/// Other references and records already admitted pass.
fn admit(counted: &mut HashSet<TypeRef>, work_spent: Option<usize>, r: TypeRef) -> Res<()> {
    if !matches!(r, TypeRef::Archive(_)) || counted.contains(&r) {
        return Ok(());
    }
    if counted.len() >= MAX_TYPE_RECORDS {
        return Err(fault(format!(
            "reaches more than {MAX_TYPE_RECORDS} archive types"
        )));
    }
    if let Some(budget) = work_spent {
        return Err(fault(work_exhausted(budget)));
    }
    counted.insert(r);
    Ok(())
}

fn work_exhausted(budget: usize) -> String {
    format!("archive types exceed the {budget}-node work budget")
}

/// Records an inline type holds by value: through arrays, not pointers.
fn by_value_refs(ty: &Ty, f: &mut dyn FnMut(TypeRef)) {
    match ty {
        Ty::Ref(TypeRef::Builtin(_)) => {}
        Ty::Ref(r) => f(*r),
        Ty::Array { element, .. } => by_value_refs(element, f),
        Ty::Pointer { .. } | Ty::Function(_) => {}
    }
}

impl<'a> Layouts<'a> {
    pub fn new(view: Resolver<'a>, abi: Abi) -> Layouts<'a> {
        Layouts {
            view,
            org: abi.organization(),
            local: HashMap::new(),
            infos: HashMap::new(),
            context: HashMap::new(),
            edges: HashMap::new(),
            closures: HashMap::new(),
            counted: HashSet::new(),
            work: 0,
            work_budget: MAX_EXTERNAL_WORK,
        }
    }

    /// The same evaluator with a smaller archive work budget, so tests can
    /// reach its edges cheaply.
    #[cfg(test)]
    pub(crate) fn with_work_budget(mut self, budget: usize) -> Layouts<'a> {
        self.work_budget = budget.min(MAX_EXTERNAL_WORK);
        self
    }

    /// `Some(budget)` once the archive work budget is spent.
    fn work_spent(&self) -> Option<usize> {
        (self.work >= self.work_budget).then_some(self.work_budget)
    }

    pub fn abi(&self) -> Abi {
        self.org.abi()
    }

    /// Size and alignment of a standalone by-value object type. The type
    /// and every record it reaches, behind pointers too, are validated.
    pub fn of(&mut self, ty: &Ty) -> Result<Layout, String> {
        check_ty(ty, false)?;
        let mut refs = Vec::new();
        walk_ty(ty, &mut |t| {
            if let Ty::Ref(r @ (TypeRef::User(_) | TypeRef::Archive(_))) = t {
                refs.push(*r);
            }
        });
        for r in refs {
            self.check(r)?;
        }
        self.ty_context(ty).map_err(|f| self.render(None, &f))?;
        self.object(ty)
            .map(|o| o.layout)
            .map_err(|f| self.render(None, &f))
    }

    /// Layout of a record, including member placements for composites.
    pub fn record(&mut self, r: TypeRef) -> Result<Rc<RecordLayout>, String> {
        self.check(r)?;
        let (r, record) = self.view.resolve(r).ok_or_else(|| missing(r))?;
        let info = self.info(r).map_err(|f| self.render(Some(r), &f))?;
        match (&info.record, info.class) {
            (Some(layout), _) => Ok(layout.clone()),
            (None, Class::Void) => Err(format!("{} is void and has no layout", record.name)),
            (None, Class::Function) => Err(format!("function type {} has no layout", record.name)),
            (None, _) => Err(format!("{} is opaque and has no layout", record.name)),
        }
    }

    /// Validates a record and everything it reaches. Records are first
    /// collected breadth-first, each checked locally before its edges are
    /// followed; contextual checks then run over the collected closure.
    pub fn check(&mut self, root: TypeRef) -> Result<(), String> {
        if matches!(root, TypeRef::Builtin(_)) {
            return Ok(());
        }
        let (root, _) = self.view.resolve(root).ok_or_else(|| missing(root))?;
        if let Some(result) = self.closures.get(&root) {
            return result
                .as_ref()
                .copied()
                .map_err(|f| self.render(Some(root), f));
        }
        let spent = self.work_spent();
        admit(&mut self.counted, spent, root).map_err(|f| f.message.to_string())?;
        let mut parents = HashMap::from([(root, None)]);
        self.check_closure(root, &mut parents)
            .map_err(|(mut r, mut f)| {
                f.at.get_or_insert(r);
                // Each ancestor on this path reaches the failing record. Other
                // visited records may still have valid closures of their own.
                loop {
                    self.edges.remove(&r);
                    self.closures.insert(r, Err(f.clone()));
                    let Some(parent) = parents[&r] else { break };
                    r = parent;
                }
                self.render(Some(root), &f)
            })
    }

    fn check_closure(
        &mut self,
        root: TypeRef,
        parents: &mut HashMap<TypeRef, Option<TypeRef>>,
    ) -> Result<(), (TypeRef, Fault)> {
        let mut queue = VecDeque::from([root]);
        let mut order = Vec::new();
        while let Some(r) = queue.pop_front() {
            match self.closures.get(&r) {
                Some(Ok(())) => continue,
                Some(Err(f)) => return Err((r, f.clone())),
                None => {}
            }
            let (_, record) = self.view.resolve(r).expect("queued references resolve");
            let edges = self.references(r, record).map_err(|f| (r, f))?;
            order.push((r, record));
            for &edge in edges.iter() {
                if let Entry::Vacant(entry) = parents.entry(edge) {
                    entry.insert(Some(r));
                    queue.push_back(edge);
                }
            }
        }
        for &(r, record) in &order {
            self.contextual(r, record).map_err(|f| (r, f))?;
        }
        for (r, _) in order {
            self.edges.remove(&r);
            self.closures.insert(r, Ok(()));
        }
        Ok(())
    }

    /// Check content before walking references, and resolve each edge once
    /// per record even if a later record prevents the closure from closing.
    fn references(&mut self, r: TypeRef, record: &TypeRecord) -> Res<Rc<[TypeRef]>> {
        if let Some(edges) = self.edges.get(&r) {
            return Ok(edges.clone());
        }
        self.local(r, record)?;
        let mut edges = Vec::new();
        let mut unique = HashSet::new();
        let mut failure = None;
        let spent = self.work_spent();
        for_each_ref(&record.kind, &mut |edge| {
            if failure.is_some() || matches!(edge, TypeRef::Builtin(_)) {
                return;
            }
            match self.view.resolve(edge) {
                None => failure = Some(fault(missing(edge))),
                Some((edge, _)) => {
                    if let Err(f) = admit(&mut self.counted, spent, edge) {
                        failure = Some(f);
                    } else if unique.insert(edge) {
                        edges.push(edge);
                    }
                }
            }
        });
        if let Some(f) = failure {
            return Err(f);
        }
        let edges: Rc<[TypeRef]> = edges.into();
        self.edges.insert(r, edges.clone());
        Ok(edges)
    }

    fn render(&self, root: Option<TypeRef>, f: &Fault) -> String {
        match f.at {
            Some(at) if Some(at) != root => {
                let name = self
                    .view
                    .resolve(at)
                    .map_or("?", |(_, record)| record.name.as_str());
                format!("{name}: {}", f.message)
            }
            _ => f.message.to_string(),
        }
    }

    /// A record's own content, plus archive-only rules and the work budget:
    /// an archive record's nodes are debited as they are examined, and none
    /// is examined once the budget is spent.
    fn local(&mut self, r: TypeRef, record: &TypeRecord) -> Res<()> {
        if let Some(result) = self.local.get(&r) {
            return result.clone();
        }
        let result = if !matches!(r, TypeRef::Archive(_)) {
            check_record(record)
        } else if let Some(budget) = self.work_spent() {
            Err(work_exhausted(budget))
        } else {
            let mut meter = Meter::new(self.work_budget - self.work);
            let result = check_record_metered(record, &mut meter);
            self.work += meter.used();
            if meter.spent() {
                Err(work_exhausted(self.work_budget))
            } else if result.is_err() {
                result
            } else if meter.saw_user_refs() {
                Err(format!(
                    "archive type {} refers to a project type",
                    record.name
                ))
            } else if record.overrides.is_some() || record.conflict_base.is_some() {
                Err(format!(
                    "archive type {} carries project-only metadata",
                    record.name
                ))
            } else {
                Ok(())
            }
        };
        let result = result.map_err(fault);
        self.local.insert(r, result.clone());
        result
    }

    /// Layout, alias classification, arrays (behind pointers too) and
    /// signatures of one record.
    fn contextual(&mut self, r: TypeRef, record: &'a TypeRecord) -> Res<()> {
        if let Some(result) = self.context.get(&r) {
            return result.clone();
        }
        let mut result = match record.kind {
            Kind::Struct(_) | Kind::Union(_) | Kind::Enum { .. } | Kind::Typedef(_) => {
                self.info(r).map(|_| ())
            }
            Kind::FunctionDef(_) | Kind::Opaque(_) => Ok(()),
        };
        if result.is_ok() {
            for_each_ty(&record.kind, &mut |ty| {
                if result.is_ok() {
                    result = self.ty_context(ty);
                }
            });
        }
        if result.is_ok()
            && let Kind::FunctionDef(shape) = &record.kind
        {
            result = self.shape(shape);
        }
        self.context.insert(r, result.clone());
        result
    }

    /// Arrays anywhere in `ty`, behind pointers and in signatures too, need
    /// complete elements, a legal stride and a total size within
    /// [`MAX_TYPE_SIZE`]; function shapes anywhere in it follow the
    /// signature rules. A zero count (a flexible tail, which `check_ty`
    /// admits only as a direct struct field) checks the element only.
    fn ty_context(&mut self, ty: &Ty) -> Res<()> {
        match ty {
            Ty::Ref(_) => Ok(()),
            Ty::Pointer { to, .. } => self.ty_context(to),
            Ty::Array { element, count } => {
                if *count == 0 {
                    self.element(element)?;
                } else {
                    self.object(ty)?;
                }
                self.ty_context(element)
            }
            Ty::Function(shape) => {
                self.shape(shape)?;
                self.ty_context(&shape.ret)?;
                for p in &shape.params {
                    self.ty_context(&p.ty)?;
                }
                Ok(())
            }
        }
    }

    fn classify(&mut self, ty: &Ty) -> Res<Class> {
        Ok(match ty {
            Ty::Ref(TypeRef::Builtin(BuiltinId::Void)) => Class::Void,
            Ty::Ref(TypeRef::Builtin(_)) | Ty::Pointer { .. } => Class::Object { array: false },
            Ty::Ref(r) => {
                let (r, _) = self.view.resolve(*r).ok_or_else(|| fault(missing(*r)))?;
                self.info(r)?.class
            }
            Ty::Array { .. } => Class::Object { array: true },
            Ty::Function(_) => Class::Function,
        })
    }

    /// C signature rules after typedefs, for adjusted parameters.
    fn shape(&mut self, shape: &FunctionShape) -> Res<()> {
        match self.classify(&shape.ret)? {
            Class::Void | Class::Object { array: false } => {}
            Class::Object { array: true } => {
                return Err(fault("functions cannot return arrays; return a pointer"));
            }
            Class::Function => {
                return Err(fault(
                    "functions cannot return functions; return a function pointer",
                ));
            }
            Class::Incomplete => {
                let e = self.object(&shape.ret).expect_err("incomplete return");
                return Err(fault(format!("return type: {}", e.message)));
            }
        }
        for p in &shape.params {
            let message = match self.classify(&p.ty)? {
                Class::Object { array: false } => continue,
                Class::Object { array: true } => {
                    "store array parameters adjusted, as a pointer to the element type".into()
                }
                Class::Function => {
                    "store function parameters adjusted, as a function pointer".into()
                }
                Class::Void => "void is not a parameter type; an empty list means (void)".into(),
                Class::Incomplete => self
                    .object(&p.ty)
                    .expect_err("incomplete parameter")
                    .message
                    .to_string(),
            };
            return Err(fault(format!("parameter {}: {message}", p.name)));
        }
        Ok(())
    }

    /// A complete by-value object type.
    fn object(&mut self, ty: &Ty) -> Res<Obj> {
        let org = self.org;
        match ty {
            Ty::Ref(TypeRef::Builtin(b)) => b
                .layout(org)
                .map(|layout| Obj {
                    layout,
                    floor: 1,
                    flexible: false,
                })
                .ok_or_else(|| fault("void has no size")),
            Ty::Ref(r) => {
                let (r, record) = self.view.resolve(*r).ok_or_else(|| fault(missing(*r)))?;
                let info = self.info(r)?;
                let name = &record.name;
                match (&info.record, info.class) {
                    (Some(l), Class::Object { .. }) => Ok(Obj {
                        layout: l.layout,
                        floor: l.align_floor,
                        flexible: l.flexible,
                    }),
                    (_, Class::Void) => Err(fault(format!("{name} is void and has no size"))),
                    (_, Class::Function) => Err(fault(format!("function type {name} has no size"))),
                    _ => Err(fault(format!("{name} is opaque and has no layout"))),
                }
            }
            Ty::Pointer { size, .. } => {
                let size = size.map_or(org.pointer_size(), u32::from);
                Ok(Obj {
                    layout: Layout {
                        size,
                        align: org.pointer_alignment(size),
                    },
                    floor: 1,
                    flexible: false,
                })
            }
            Ty::Array { element, count } => {
                if *count == 0 {
                    return Err(fault(
                        "a flexible array is valid only as the last struct field",
                    ));
                }
                let e = self.element(element)?;
                let size = u64::from(e.layout.size) * u64::from(*count);
                if size > u64::from(MAX_TYPE_SIZE) {
                    return Err(fault(format!(
                        "array exceeds the {} MiB type size limit",
                        MAX_TYPE_SIZE >> 20
                    )));
                }
                Ok(Obj {
                    layout: Layout {
                        size: size as u32,
                        align: e.layout.align,
                    },
                    floor: e.floor,
                    flexible: false,
                })
            }
            Ty::Function(_) => Err(fault("a function type has no size")),
        }
    }

    /// An array element: complete, positive size, a legal stride and no
    /// flexible array member.
    fn element(&mut self, element: &Ty) -> Res<Obj> {
        let e = self.object(element)?;
        if e.layout.size == 0 {
            return Err(fault("arrays of zero-size elements are invalid"));
        }
        if e.flexible {
            return Err(fault(
                "a type with a flexible array member cannot be an array element",
            ));
        }
        if e.layout.size % e.layout.align != 0 {
            return Err(fault(format!(
                "array elements of {} bytes cannot keep their {}-byte alignment",
                e.layout.size, e.layout.align
            )));
        }
        Ok(e)
    }

    fn bit_base(&mut self, ty: &Ty) -> Res<BitBase> {
        let invalid = || fault("bitfields need an integer or enum type");
        match ty {
            Ty::Ref(TypeRef::Builtin(b)) if b.is_integer() => Ok(BitBase {
                layout: b.layout(self.org).ok_or_else(invalid)?,
                is_bool: *b == BuiltinId::Bool,
                aligned: false,
            }),
            Ty::Ref(r @ (TypeRef::User(_) | TypeRef::Archive(_))) => {
                let (r, _) = self.view.resolve(*r).ok_or_else(|| fault(missing(*r)))?;
                self.info(r)?.bit_base.ok_or_else(invalid)
            }
            _ => Err(invalid()),
        }
    }

    /// The record's evaluated properties, computed with an explicit stack:
    /// each record's by-value dependencies are finished before it is.
    fn info(&mut self, root: TypeRef) -> Res<Rc<Info<'a>>> {
        match self.infos.get(&root) {
            Some(Slot::Done(result)) => return result.clone(),
            Some(Slot::Visiting) => {
                let name = self
                    .view
                    .resolve(root)
                    .map_or("?", |(_, record)| record.name.as_str());
                return Err(fault(format!("{name} contains itself by value")));
            }
            None => {}
        }
        let mut stack: Vec<Frame<'a>> = Vec::new();
        self.enter(root, &mut stack);
        while let Some(top) = stack.last_mut() {
            if let Some(&d) = top.deps.get(top.next) {
                top.next += 1;
                match self.infos.get(&d) {
                    Some(Slot::Done(_)) => {}
                    Some(Slot::Visiting) => {
                        stack.last_mut().expect("frame").cycle.get_or_insert(d);
                    }
                    None => self.enter(d, &mut stack),
                }
                continue;
            }
            let frame = stack.pop().expect("frame");
            let result = self.finish_frame(&frame);
            self.infos.insert(frame.r, Slot::Done(result));
        }
        match &self.infos[&root] {
            Slot::Done(result) => result.clone(),
            Slot::Visiting => unreachable!("the worklist finishes every frame"),
        }
    }

    fn enter(&mut self, r: TypeRef, stack: &mut Vec<Frame<'a>>) {
        let Some((_, record)) = self.view.resolve(r) else {
            self.infos.insert(r, Slot::Done(Err(fault(missing(r)))));
            return;
        };
        if let Err(f) = self.local(r, record) {
            self.infos.insert(r, Slot::Done(Err(f)));
            return;
        }
        let mut deps = Vec::new();
        let mut unique = HashSet::new();
        let mut failure = None;
        let view = self.view;
        let mut add = |d: TypeRef| {
            if failure.is_none() {
                match view.resolve(d) {
                    None => failure = Some(missing(d)),
                    Some((d, _)) => {
                        if unique.insert(d) {
                            deps.push(d);
                        }
                    }
                }
            }
        };
        match &record.kind {
            Kind::Struct(c) | Kind::Union(c) => {
                c.fields.iter().for_each(|f| by_value_refs(&f.ty, &mut add))
            }
            Kind::Typedef(td) => by_value_refs(&td.ty, &mut add),
            Kind::Enum { .. } | Kind::FunctionDef(_) | Kind::Opaque(_) => {}
        }
        if let Some(message) = failure {
            let f = Fault {
                at: Some(r),
                message: message.into(),
            };
            self.infos.insert(r, Slot::Done(Err(f)));
            return;
        }
        self.infos.insert(r, Slot::Visiting);
        stack.push(Frame {
            r,
            record,
            deps,
            next: 0,
            cycle: None,
        });
    }

    fn finish_frame(&mut self, frame: &Frame<'a>) -> Res<Rc<Info<'a>>> {
        let here = |message: String| Fault {
            at: Some(frame.r),
            message: message.into(),
        };
        if let Some(c) = frame.cycle {
            let name = self
                .view
                .resolve(c)
                .map_or("?", |(_, record)| record.name.as_str());
            return Err(here(format!("{name} contains itself by value")));
        }
        let mut height = 1;
        for d in &frame.deps {
            match &self.infos[d] {
                Slot::Done(Ok(info)) => height = height.max(info.height + 1),
                Slot::Done(Err(f)) => return Err(f.clone()),
                Slot::Visiting => unreachable!("cycles are flagged when found"),
            }
        }
        let name = &frame.record.name;
        if height > MAX_NESTING {
            return Err(here(format!(
                "{name} nests types by value more than {MAX_NESTING} levels deep"
            )));
        }
        let at_here = |mut f: Fault| {
            f.at.get_or_insert(frame.r);
            f
        };
        let object = |record: RecordLayout, names| Info {
            class: Class::Object { array: false },
            record: Some(Rc::new(record)),
            bit_base: None,
            height,
            names,
        };
        let info = match &frame.record.kind {
            Kind::Struct(c) => {
                let (layout, names) = self.composite(c, false, name).map_err(at_here)?;
                object(layout, names)
            }
            Kind::Union(c) => {
                let (layout, names) = self.composite(c, true, name).map_err(at_here)?;
                object(layout, names)
            }
            Kind::Enum { size, .. } => {
                let layout = Layout {
                    size: u32::from(*size),
                    align: self.org.size_alignment(u32::from(*size)),
                };
                Info {
                    bit_base: Some(BitBase {
                        layout,
                        is_bool: false,
                        aligned: false,
                    }),
                    ..object(
                        RecordLayout {
                            layout,
                            members: Vec::new(),
                            align_floor: 1,
                            flexible: false,
                        },
                        None,
                    )
                }
            }
            Kind::Typedef(td) => self.typedef(td, height).map_err(at_here)?,
            Kind::FunctionDef(_) => Info {
                class: Class::Function,
                record: None,
                bit_base: None,
                height,
                names: None,
            },
            Kind::Opaque(_) => Info {
                class: Class::Incomplete,
                record: None,
                bit_base: None,
                height,
                names: None,
            },
        };
        Ok(Rc::new(info))
    }

    fn typedef(&mut self, td: &Typedef, height: usize) -> Res<Info<'a>> {
        let plain = |layout: Layout, floor: u32, flexible: bool| RecordLayout {
            layout,
            members: Vec::new(),
            align_floor: floor,
            flexible,
        };
        let mut names = None;
        let (class, mut record, mut bit_base) = match &td.ty {
            Ty::Ref(TypeRef::Builtin(BuiltinId::Void)) => (Class::Void, None, None),
            Ty::Ref(TypeRef::Builtin(b)) => {
                let layout = b.layout(self.org).ok_or_else(|| fault("no layout"))?;
                let bits = b.is_integer().then_some(BitBase {
                    layout,
                    is_bool: *b == BuiltinId::Bool,
                    aligned: false,
                });
                (
                    Class::Object { array: false },
                    Some(plain(layout, 1, false)),
                    bits,
                )
            }
            Ty::Ref(r) => {
                let (r, _) = self.view.resolve(*r).ok_or_else(|| fault(missing(*r)))?;
                let info = self.info(r)?;
                names = info.names.clone();
                let record = info
                    .record
                    .as_deref()
                    .map(|l| plain(l.layout, l.align_floor, l.flexible));
                (info.class, record, info.bit_base)
            }
            ty @ (Ty::Pointer { .. } | Ty::Array { .. }) => {
                let o = self.object(ty)?;
                let array = matches!(ty, Ty::Array { .. });
                (
                    Class::Object { array },
                    Some(plain(o.layout, o.floor, o.flexible)),
                    None,
                )
            }
            Ty::Function(_) => return Err(fault("a function type is valid only behind a pointer")),
        };
        if let Some(n) = td.align {
            let Some(l) = record.as_mut() else {
                return Err(fault("an alignment attribute needs a complete type"));
            };
            let natural = l.layout.align;
            match self.org.align_floor {
                // GNU typedef alignment can raise or lower alignment.
                AlignFloor::None => l.layout.align = n,
                policy => {
                    l.layout.align = natural.max(n);
                    let floor = match policy {
                        AlignFloor::WholeType => l.layout.align,
                        _ => request_floor(policy, Some(n)),
                    };
                    l.align_floor = l.align_floor.max(floor);
                }
            }
            if let Some(b) = bit_base.as_mut() {
                b.layout.align = l.layout.align;
                b.aligned = true;
            }
        }
        Ok(Info {
            class,
            record: record.map(Rc::new),
            bit_base,
            height,
            names,
        })
    }

    /// Any unnamed non-bitfield struct or union member is treated as
    /// anonymous, including through a typedef. Tags are unavailable here.
    fn anonymous_names(&mut self, ty: &Ty) -> Res<Option<MemberNames<'a>>> {
        match ty {
            Ty::Ref(r @ (TypeRef::User(_) | TypeRef::Archive(_))) => {
                let (r, _) = self.view.resolve(*r).ok_or_else(|| fault(missing(*r)))?;
                Ok(self.info(r)?.names.clone())
            }
            _ => Ok(None),
        }
    }

    /// The record's layout and validated member namespace.
    fn composite(
        &mut self,
        c: &'a Composite,
        union: bool,
        name: &str,
    ) -> Res<(RecordLayout, Option<MemberNames<'a>>)> {
        let org = self.org;
        let policy = org.align_floor;
        if c.packing == Packing::GnuPacked && org.is_ms() {
            return Err(fault(
                "the GNU packed attribute is not supported on MSVC ABIs",
            ));
        }
        let mut members = Vec::with_capacity(c.fields.len());
        // The floor members convey on MS ABIs (computed layouts only).
        let mut held_floor = 1;
        let mut flexible = false;
        let mut direct = Vec::new();
        let mut promoted = Vec::new();
        for field in &c.fields {
            let ctx = |f: Fault| Fault {
                message: format!("field {}: {}", field.name, f.message).into(),
                ..f
            };
            let err = |m: &str| ctx(fault(m));
            members.push(match field.bits {
                Some(bits) => {
                    let base = self.bit_base(&field.ty).map_err(ctx)?;
                    if base.is_bool && bits.width > 1 {
                        return Err(err("a bool bitfield has at most one bit"));
                    }
                    if base.aligned {
                        // GCC places such a bitfield in a unit of the
                        // typedef's alignment, Clang does not; MSVC has no
                        // oracle. Reject rather than pick one.
                        return Err(err(
                            "bitfields of typedefs with an alignment attribute are not supported",
                        ));
                    }
                    if u32::from(bits.width) > 8 * base.layout.size {
                        return Err(err("bitfield is wider than its type"));
                    }
                    Member::Bits {
                        width: bits.width,
                        base_size: base.layout.size,
                        base_align: base.layout.align,
                        named: !field.name.is_empty(),
                    }
                }
                None => {
                    let (obj, tail) = match &field.ty {
                        Ty::Array { element, count: 0 } => {
                            if direct.is_empty() && promoted.is_empty() {
                                return Err(err(
                                    "a flexible array member must follow a named member (directly or through an anonymous struct or union)",
                                ));
                            }
                            let e = self.element(element).map_err(ctx)?;
                            let layout = Layout {
                                size: 0,
                                align: e.layout.align,
                            };
                            (Obj { layout, ..e }, true)
                        }
                        ty => (self.object(ty).map_err(ctx)?, false),
                    };
                    if obj.flexible && !union {
                        return Err(err(
                            "a type with a flexible array member cannot be a struct member",
                        ));
                    }
                    flexible |= obj.flexible || tail;
                    let natural = obj.layout.align;
                    let declared = field.align.unwrap_or(1);
                    let (align, member_floor) = match policy {
                        AlignFloor::None if c.packing == Packing::GnuPacked => (declared, declared),
                        AlignFloor::None => (natural.max(declared), 1),
                        _ => (
                            natural.max(declared),
                            obj.floor.max(request_floor(policy, field.align)),
                        ),
                    };
                    if org.is_ms() {
                        held_floor = u32::max(held_floor, member_floor);
                    }
                    Member::Plain {
                        size: obj.layout.size,
                        align,
                        floor: member_floor,
                    }
                }
            });
            if !field.name.is_empty() {
                direct.push(field);
            } else if field.bits.is_none()
                && let Some(names) = self.anonymous_names(&field.ty).map_err(ctx)?
            {
                promoted.push(names);
            }
        }
        let names = member_names(direct, promoted)?;
        let result = match c.packing {
            Packing::Disabled => explicit_layout(c, &members, union, org),
            _ if union => layout::pack_union(&members, c.packing, c.alignment, org),
            _ => layout::pack_struct(&members, c.packing, c.alignment, org),
        }
        .map_err(fault)?;
        let Layout { size, align } = result.layout;
        if size == 0 {
            return Err(fault(format!("{name} is empty; use an opaque type")));
        }
        if c.packing == Packing::Disabled && size % align != 0 {
            return Err(fault(format!(
                "{name} has an explicit size of {size} bytes, not a multiple of its {align}-byte alignment"
            )));
        }
        if c.packing != Packing::Disabled && c.size != 0 && c.size != size {
            return Err(fault(format!(
                "{name} is declared as {} bytes but lays out as {size}",
                c.size
            )));
        }
        let floor = match (c.packing, c.alignment) {
            // An explicit layout is an authoritative snapshot: the importer
            // states the whole floor, and member floors are not added.
            (Packing::Disabled, _) => {
                if !org.is_ms() && c.align_floor != 1 {
                    return Err(fault(format!(
                        "{name}: pack floors exist only on MSVC ABIs"
                    )));
                }
                if c.align_floor > align {
                    return Err(fault(format!(
                        "{name}: pack floor {} exceeds its {align}-byte alignment",
                        c.align_floor
                    )));
                }
                c.align_floor
            }
            _ if !org.is_ms() => 1,
            (_, alignment) => held_floor.max(match alignment {
                Alignment::Default => 1,
                Alignment::Machine if policy == AlignFloor::WholeType => align,
                Alignment::Machine => org.machine_alignment(),
                Alignment::Explicit(_) if policy == AlignFloor::WholeType => align,
                Alignment::Explicit(n) => request_floor(policy, Some(n)),
            }),
        };
        Ok((
            RecordLayout {
                layout: result.layout,
                members: result.members,
                align_floor: floor,
                flexible,
            },
            names,
        ))
    }
}

/// C11 6.7.2.1p13 and 6.2.3 put direct and promoted member names in one
/// namespace. Reuse a sole contributor's validated names without visiting
/// them, including when it was itself a merge or reached through typedefs.
fn member_names<'a>(
    direct: Vec<&'a Field>,
    mut promoted: Vec<MemberNames<'a>>,
) -> Res<Option<MemberNames<'a>>> {
    if direct.is_empty() && promoted.len() <= 1 {
        return Ok(promoted.pop());
    }
    let count = direct.len() + promoted.iter().map(|names| names.count).sum::<usize>();
    if count > MAX_MEMBER_NAMES {
        return Err(fault(format!(
            "direct and promoted names exceed the {MAX_MEMBER_NAMES}-member namespace limit"
        )));
    }
    let names = MemberNamespace {
        direct,
        promoted,
        count,
    };
    if !names.promoted.is_empty() {
        // Local content validation already checked direct names. Flatten
        // only for a merge, and cache the shared children, not their fields.
        let mut fields = Vec::with_capacity(count);
        names.append_fields(&mut fields);
        fields.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        if let Some(pair) = fields.windows(2).find(|pair| pair[0].name == pair[1].name) {
            return Err(fault(format!(
                "member name {} is used more than once, counting names promoted from anonymous members",
                pair[0].name
            )));
        }
    }
    Ok(Some(Rc::new(names)))
}

/// Checks a `Packing::Disabled` composite: members stay within the size,
/// struct members are in order and never overlap, union members start at 0.
/// Unaligned member offsets are representable; recorded offsets are kept.
fn explicit_layout(
    c: &Composite,
    members: &[Member],
    union: bool,
    org: &DataOrganization,
) -> Result<CompositeLayout, String> {
    let size_bits = u64::from(c.size) * 8;
    let mut end_so_far = 0u64;
    let mut placements = Vec::with_capacity(members.len());
    for (field, member) in c.fields.iter().zip(members) {
        let (start, end, length, first) = match (*member, field.bits) {
            (Member::Bits { width, .. }, Some(bits)) => {
                let start = u64::from(field.offset) * 8 + u64::from(bits.first);
                let length = (u32::from(bits.first) + u32::from(width)).div_ceil(8);
                (start, start + u64::from(width), length, bits.first)
            }
            (Member::Plain { size, .. }, _) => {
                let start = u64::from(field.offset) * 8;
                (start, start + u64::from(size) * 8, size, 0)
            }
            (Member::Bits { .. }, None) => {
                unreachable!("bitfield members come from bitfield fields")
            }
        };
        if end > size_bits {
            return Err(format!(
                "field {} extends past the end of the type",
                field.name
            ));
        }
        if union && field.offset != 0 {
            return Err(format!("union field {} must start at offset 0", field.name));
        }
        if !union {
            if start < end_so_far {
                return Err(format!(
                    "field {} overlaps or precedes the previous field",
                    field.name
                ));
            }
            end_so_far = end;
        }
        placements.push(Some(Placement {
            offset: field.offset,
            length,
            first_bit: first,
        }));
    }
    Ok(CompositeLayout {
        layout: Layout {
            size: c.size,
            align: layout::unpacked_alignment(c.alignment, org),
        },
        members: placements,
    })
}
