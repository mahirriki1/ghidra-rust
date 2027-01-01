//! Bounded, address-owned function prototypes applied through public engine APIs.
mod definition;
mod install;
mod storage;
#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests;

pub use install::apply;
pub(crate) use install::apply_replay;
pub(crate) use storage::Planner;
pub use storage::{ArgumentMode, ArgumentRegister, CallingConvention, StoragePlan};

use crate::model::BinaryInfo;
pub use crate::semantic::{SIGNATURE_LOCAL_FINGERPRINT, local_fingerprint};
use crate::type_store::{BuiltinId, Ty, TypeId as ProjectId, TypeRef, history::ProjectTypes};
use ghidra_decompiler::{
    address::Address,
    architecture::Architecture,
    error::Error,
    fspec::{ParameterPieces, PrototypePieces, assign_storage_glb},
    funcdata::Funcdata,
    types::{TypeFactory, TypeId, TypeMetatype},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

// Storage is independent of the wire page size. Bound both the count of
// symbols installed and the total work for arguments and nested types.
pub const MAX_SIGNATURES: usize = 1024;
pub const MAX_PARAMETERS: usize = 32;
pub const MAX_TOTAL_PARAMETERS: usize = 4096;
pub const MAX_SIGNATURE_BYTES: usize = crate::replay_frames::DOCUMENT;
pub const MAX_POINTER_DEPTH: u8 = 4;
pub const MAX_INFERRED_NOTES: usize = MAX_PARAMETERS + 8;
pub const SIGNATURE_FINGERPRINT: &str = "signature-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
// Editing and local identities remain compatible with scalar v3 annotations.
// Render caches also depend on the ABI implementation, notably x86 stack pop.
pub(crate) const STORAGE_FINGERPRINT: &str =
    "prototype-storage-v2:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
const MAX_CONTEXT: usize = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SignatureBase {
    Void,
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    Builtin(BuiltinId),
    Project(ProjectId),
}

impl SignatureBase {
    pub fn from_builtin(id: BuiltinId) -> Self {
        match id {
            BuiltinId::Void => Self::Void,
            BuiltinId::Int8 => Self::I8,
            BuiltinId::UInt8 => Self::U8,
            BuiltinId::Int16 => Self::I16,
            BuiltinId::UInt16 => Self::U16,
            BuiltinId::Int32 => Self::I32,
            BuiltinId::UInt32 => Self::U32,
            BuiltinId::Int64 => Self::I64,
            BuiltinId::UInt64 => Self::U64,
            BuiltinId::Float => Self::F32,
            BuiltinId::Double => Self::F64,
            _ => Self::Builtin(id),
        }
    }

    pub fn reference(self) -> TypeRef {
        use SignatureBase::*;
        TypeRef::Builtin(match self {
            Void => BuiltinId::Void,
            I8 => BuiltinId::Int8,
            U8 => BuiltinId::UInt8,
            I16 => BuiltinId::Int16,
            U16 => BuiltinId::UInt16,
            I32 => BuiltinId::Int32,
            U32 => BuiltinId::UInt32,
            I64 => BuiltinId::Int64,
            U64 => BuiltinId::UInt64,
            F32 => BuiltinId::Float,
            F64 => BuiltinId::Double,
            Builtin(id) => id,
            Project(id) => return TypeRef::User(id),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureType {
    pub base: SignatureBase,
    pub pointer_depth: u8,
}
impl SignatureType {
    pub fn validate(&self) -> Result<(), String> {
        if self.pointer_depth > MAX_POINTER_DEPTH {
            return Err("Signature pointer depth exceeds four".into());
        }
        if matches!(self.base, SignatureBase::Project(ProjectId(0)))
            || matches!(self.base, SignatureBase::Builtin(id) if SignatureBase::from_builtin(id) != self.base)
        {
            return Err("Invalid or noncanonical signature type".into());
        }
        Ok(())
    }

    pub fn ty(self) -> Ty {
        (0..self.pointer_depth).fold(Ty::Ref(self.base.reference()), |ty, _| Ty::pointer(ty))
    }

    pub fn is_void(&self) -> bool {
        self.base == SignatureBase::Void && self.pointer_depth == 0
    }
}
impl std::fmt::Display for SignatureType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.base.reference() {
            TypeRef::Builtin(id) => f.write_str(id.c_spelling())?,
            TypeRef::User(id) => write!(f, "type #{}", id.0)?,
            TypeRef::Archive(_) => unreachable!(),
        }
        for _ in 0..self.pointer_depth {
            f.write_str(" *")?;
        }
        Ok(())
    }
}

fn short_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    struct Short;
    impl serde::de::Visitor<'_> for Short {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a string of at most 256 bytes")
        }
        fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<String, E> {
            if s.len() > 256 {
                return Err(E::custom("Signature string exceeds 256 bytes"));
            }
            Ok(s.to_owned())
        }
    }
    d.deserialize_str(Short)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureParameter {
    #[serde(deserialize_with = "short_string")]
    pub name: String,
    pub ty: SignatureType,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionSignature {
    #[serde(default, skip_serializing_if = "ArgumentMode::is_standard")]
    pub arguments: ArgumentMode,
    pub function: u64,
    #[serde(deserialize_with = "short_string")]
    pub engine: String,
    #[serde(deserialize_with = "short_string")]
    pub abi: String,
    #[serde(default, skip_serializing_if = "CallingConvention::is_default")]
    pub convention: CallingConvention,
    /// Hash of the referenced project IDs and their transitive contents.
    /// Omitted for portable signatures, preserving the v3 annotation digest.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "short_string"
    )]
    pub type_context: String,
    pub return_type: SignatureType,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_PARAMETERS }>")]
    pub parameters: Vec<SignatureParameter>,
}
fn validate_context(s: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > MAX_CONTEXT
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err("Invalid signature engine or ABI identifier".into());
    }
    Ok(())
}
impl FunctionSignature {
    fn types(&self) -> impl Iterator<Item = SignatureType> + '_ {
        std::iter::once(self.return_type).chain(self.parameters.iter().map(|p| p.ty))
    }

    pub fn uses_project_types(&self) -> bool {
        self.types()
            .any(|ty| matches!(ty.base, SignatureBase::Project(_)))
    }

    pub(crate) fn extended(&self) -> bool {
        !self.arguments.is_standard()
            || !self.convention.is_default()
            || self.types().any(|ty| {
                matches!(
                    ty.base,
                    SignatureBase::F32
                        | SignatureBase::F64
                        | SignatureBase::Builtin(_)
                        | SignatureBase::Project(_)
                )
            })
    }

    fn binding(&self, types: &ProjectTypes) -> Result<String, String> {
        if !self.uses_project_types() {
            return Ok(String::new());
        }
        let mut digest = Sha256::new();
        digest.update(b"ghidra-rust/prototype-types/v1\0");
        for ty in self.types() {
            if let SignatureBase::Project(id) = ty.base {
                digest.update(id.0.to_le_bytes());
                digest.update(types.type_hash(id).ok_or_else(|| format!(
                    "Function {:#x} uses missing project type #{}. Change its signature before deleting the type.",
                    self.function, id.0
                ))?);
            }
        }
        Ok(format!("{:x}", digest.finalize()))
    }

    /// Only for an explicit edit or type transaction. Never rebind an import
    /// by name or by a coincidentally equal ID from a different project.
    pub fn bind_types(&mut self, types: &ProjectTypes) -> Result<(), String> {
        self.type_context = self.binding(types)?;
        Ok(())
    }

    pub fn check_types(&self, types: &ProjectTypes) -> Result<(), String> {
        if self.binding(types)? != self.type_context {
            return Err(format!(
                "Signature at {:#x} belongs to different project type definitions",
                self.function
            ));
        }
        Ok(())
    }

    /// Structural validation deliberately permits saved incompatible engine/ABI IDs.
    pub fn validate(&self) -> Result<(), String> {
        validate_context(&self.engine)?;
        validate_context(&self.abi)?;
        self.arguments.validate(self.parameters.len())?;
        self.return_type.validate()?;
        if self.parameters.len() > MAX_PARAMETERS {
            return Err("Signature has too many parameters".into());
        }
        if (self.uses_project_types() && !crate::search::valid_digest(&self.type_context))
            || (!self.uses_project_types() && !self.type_context.is_empty())
        {
            return Err("Signature must bind exactly its referenced project types".into());
        }
        let mut names = BTreeSet::new();
        for parameter in &self.parameters {
            crate::semantic::validate_name(&parameter.name)?;
            parameter.ty.validate()?;
            if parameter.ty.is_void() || !names.insert(&parameter.name) {
                return Err("Signature parameters need distinct names and non-void types".into());
            }
        }
        Ok(())
    }
}

/// Refresh hashes only as part of a validated type transaction. A missing
/// definition aborts the entire edit, including a delete via type undo.
pub(crate) fn rebound(
    signatures: &[FunctionSignature],
    types: &ProjectTypes,
) -> Result<Vec<FunctionSignature>, String> {
    let mut result = signatures.to_vec();
    for signature in &mut result {
        signature.bind_types(types)?;
    }
    validate_signatures(&result)?;
    Ok(result)
}

/// Expensive layout work for the type editor's background job. Pending
/// overrides from another engine/ABI remain saved, as in normal replay.
pub(crate) fn check_type_edit(
    signatures: &[FunctionSignature],
    types: &ProjectTypes,
    abi: crate::type_store::Abi,
) -> Result<Vec<FunctionSignature>, String> {
    let next = rebound(signatures, types)?;
    let mut planner = Planner::new(types, abi);
    for signature in &next {
        if signature.uses_project_types()
            && signature.abi == abi.language()
            && signature.engine == SIGNATURE_FINGERPRINT
        {
            planner
                .plan(signature)
                .map_err(|e| format!("Signature at {:#x}: {e}", signature.function))?;
        }
    }
    Ok(next)
}

pub(crate) fn layout_abi(info: &BinaryInfo) -> Result<crate::type_store::Abi, String> {
    crate::project::type_abi(info)
}

pub fn validate_signatures(signatures: &[FunctionSignature]) -> Result<(), String> {
    if signatures.len() > MAX_SIGNATURES {
        return Err("Too many function signatures".into());
    }
    let mut entries = BTreeSet::new();
    let mut parameters = 0;
    for signature in signatures {
        signature.validate()?;
        parameters += signature.parameters.len();
        if parameters > MAX_TOTAL_PARAMETERS || !entries.insert(signature.function) {
            return Err("Duplicate signature entry or too many total parameters".into());
        }
    }
    if serde_json::to_vec(signatures)
        .map_err(|e| e.to_string())?
        .len()
        > MAX_SIGNATURE_BYTES
    {
        return Err(format!(
            "Function signatures exceed the {} KiB limit",
            MAX_SIGNATURE_BYTES / 1024
        ));
    }
    Ok(())
}

/// Stage a single address-owned change. The worker still verifies the
/// inventory, engine model and actual symbol storage before any GUI commit.
pub(crate) fn replacing(
    current: &[FunctionSignature],
    function: u64,
    replacement: Option<FunctionSignature>,
) -> Result<Vec<FunctionSignature>, String> {
    if replacement.as_ref().is_some_and(|s| s.function != function) {
        return Err("Signature function does not match the editor".into());
    }
    let mut signatures = current.to_vec();
    signatures.retain(|s| s.function != function);
    signatures.extend(replacement);
    signatures.sort_by_key(|s| s.function);
    validate_signatures(&signatures)?;
    Ok(signatures)
}

pub(crate) fn valid_statuses(
    signatures: &[FunctionSignature],
    statuses: &[crate::model::SignatureStatus],
) -> bool {
    if statuses.is_empty() {
        return true;
    }
    let entries: BTreeSet<_> = signatures.iter().map(|s| s.function).collect();
    statuses.len() <= signatures.len()
        && statuses.windows(2).all(|w| w[0].function < w[1].function)
        && statuses.iter().all(|status| {
            !status.reason.trim().is_empty()
                && status.reason.len() <= 1024
                && entries.contains(&status.function)
        })
}

/// Order independent digest of the complete signature state (including empty state).
pub fn state_digest(signatures: &[FunctionSignature]) -> String {
    let mut sorted: Vec<_> = signatures.iter().collect();
    sorted.sort_by_key(|s| s.function);
    let bytes = serde_json::to_vec(&sorted).expect("Signature serialization cannot fail");
    format!("{:x}", Sha256::digest(bytes))
}

pub fn current_abi(info: &BinaryInfo) -> Result<String, String> {
    Ok(layout_abi(info)?.language().to_owned())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferredParameter {
    #[serde(deserialize_with = "short_string")]
    pub name: String,
    pub ty: Option<SignatureType>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferredSignature {
    #[serde(default, skip_serializing_if = "ArgumentMode::is_standard")]
    pub arguments: ArgumentMode,
    #[serde(default, skip_serializing_if = "CallingConvention::is_default")]
    pub convention: CallingConvention,
    pub return_type: Option<SignatureType>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_PARAMETERS }>")]
    pub parameters: Vec<InferredParameter>,
    #[serde(deserialize_with = "short_string")]
    pub abi: String,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_INFERRED_NOTES }>")]
    pub unsupported: Vec<String>,
}
impl InferredSignature {
    pub(crate) fn formal(signature: &FunctionSignature) -> Self {
        Self {
            arguments: signature.arguments.clone(),
            convention: signature.convention,
            abi: signature.abi.clone(),
            return_type: Some(signature.return_type),
            parameters: signature
                .parameters
                .iter()
                .map(|p| InferredParameter {
                    name: p.name.clone(),
                    ty: Some(p.ty),
                })
                .collect(),
            unsupported: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_context(&self.abi)?;
        self.arguments.validate(self.parameters.len())?;
        if self.parameters.len() > MAX_PARAMETERS
            || self.unsupported.len() > MAX_INFERRED_NOTES
            || self.unsupported.iter().any(|s| s.len() > 256)
        {
            return Err("Inferred signature exceeds limits".into());
        }
        if let Some(ty) = self.return_type {
            ty.validate()?;
        }
        for p in &self.parameters {
            if p.name.len() > 256 {
                return Err("Inferred parameter name exceeds limit".into());
            }
            if let Some(ty) = p.ty {
                ty.validate()?;
                if ty.is_void() {
                    return Err("Invalid inferred void parameter".into());
                }
            }
        }
        Ok(())
    }
}

fn inferred_type(types: &TypeFactory, mut id: TypeId) -> Option<SignatureType> {
    let mut pointer_depth = 0;
    while types.get(id).get_metatype() == TypeMetatype::Ptr {
        if pointer_depth == MAX_POINTER_DEPTH {
            return None;
        }
        let tp = types.get(id);
        if tp.get_size() != types.get_size_of_pointer()
            || tp.get_word_size() != 1
            || tp.get_space().is_some()
        {
            return None;
        }
        pointer_depth += 1;
        id = tp.get_ptr_to();
    }
    let tp = types.get(id);
    let base = match (tp.get_metatype(), tp.get_size()) {
        (TypeMetatype::Void, _) => SignatureBase::Void,
        (TypeMetatype::Int, 1) => SignatureBase::I8,
        (TypeMetatype::Uint, 1) => SignatureBase::U8,
        (TypeMetatype::Int, 2) => SignatureBase::I16,
        (TypeMetatype::Uint, 2) => SignatureBase::U16,
        (TypeMetatype::Int, 4) => SignatureBase::I32,
        (TypeMetatype::Uint, 4) => SignatureBase::U32,
        (TypeMetatype::Int, 8) => SignatureBase::I64,
        (TypeMetatype::Uint, 8) => SignatureBase::U64,
        (TypeMetatype::Float, 4) => SignatureBase::F32,
        (TypeMetatype::Float, 8) => SignatureBase::F64,
        _ => return None,
    };
    Some(SignatureType {
        base,
        pointer_depth,
    })
}

fn type_description(types: &TypeFactory, id: TypeId) -> String {
    let tp = types.get(id);
    let name: String = tp.get_name().chars().take(96).collect();
    // Bound bytes, not just Unicode scalar count.
    let name: String = name
        .char_indices()
        .take_while(|(i, c)| i + c.len_utf8() <= 96)
        .map(|(_, c)| c)
        .collect();
    format!(
        "{:?} ({} bytes, '{}')",
        tp.get_metatype(),
        tp.get_size(),
        name
    )
}

/// A single field that fills a record can be resolved as the field or as
/// the enclosing record. The pinned SplitDatatype::split_copy carries the
/// field index onto scalar array elements, which have no field to resolve.
/// Check only by-value pieces of the installed prototype, including its
/// output. Pointers and unrelated functions retain normal array splitting.
pub(crate) fn has_array_wrapper(data: &mut Funcdata, arch: &Architecture) -> bool {
    let Some(types) = arch.types.as_ref() else {
        return false;
    };
    let wrapper = |id| {
        let ty = types.get(id);
        ty.get_metatype() == TypeMetatype::Struct
            && ty.needs_resolution()
            && matches!(ty.get_fields(), [field] if types.get(field.tp).get_metatype() == TypeMetatype::Array)
    };
    let proto = data.get_func_proto_mut();
    proto
        .get_output_ref()
        .is_some_and(|p| wrapper(p.get_type(arch)))
        || (0..proto.num_params(arch).min(MAX_PARAMETERS as i32 + 1)).any(|i| {
            proto
                .get_param(i, arch)
                .is_some_and(|p| wrapper(p.get_type(arch)))
        })
}

/// Called after the complete analysis action and before Program clears analysis.
pub(crate) fn capture(
    data: &mut Funcdata,
    architecture: &Architecture,
    abi: &str,
) -> InferredSignature {
    let proto = data.get_func_proto_mut();
    let mut result = InferredSignature {
        arguments: ArgumentMode::Standard,
        convention: CallingConvention::Default,
        return_type: None,
        parameters: Vec::new(),
        abi: abi.into(),
        unsupported: Vec::new(),
    };
    if proto.is_dotdotdot() {
        if proto.num_params(architecture) > 0 {
            result.arguments = ArgumentMode::Variadic;
        } else {
            result
                .unsupported
                .push("Variadic prototype has no known fixed prefix".into());
        }
    }
    if proto.has_input_errors() || proto.has_output_errors() {
        result
            .unsupported
            .push("Engine reported prototype storage errors".into());
    }
    if proto.get_model() != architecture.defaultfp {
        let model = proto
            .get_model()
            .map(|id| architecture.proto_models[id].get_name());
        if let Some(convention) = CallingConvention::for_model(abi, model) {
            result.convention = convention;
        } else {
            result.unsupported.push(
                "Inferred calling convention is unavailable. Choose a supported model.".into(),
            );
        }
    }
    let Some(types) = architecture.types.as_ref() else {
        result
            .unsupported
            .push("Missing engine type factory".into());
        return result;
    };
    let output = proto.get_output_ref();
    result.return_type = output.and_then(|p| inferred_type(types, p.get_type(architecture)));
    if output
        .is_some_and(|p| p.is_hidden_return(architecture) || p.is_indirect_storage(architecture))
    {
        result.return_type = None;
    }
    if result.return_type.is_none() {
        let description = output
            .map(|p| type_description(types, p.get_type(architecture)))
            .unwrap_or_else(|| "missing type".into());
        result
            .unsupported
            .push(format!("Unsupported return type/storage: {description}"));
    }
    let count = proto.num_params(architecture);
    if count > MAX_PARAMETERS as i32 {
        result
            .unsupported
            .push("Inferred prototype exceeds 32 parameters".into());
    }
    // Do not copy an unbounded engine prototype just to truncate it afterward.
    for i in 0..count.min(MAX_PARAMETERS as i32) {
        let Some(parameter) = proto.get_param(i, architecture) else {
            result
                .unsupported
                .push(format!("Missing engine parameter {}", i + 1));
            result.parameters.push(InferredParameter {
                name: String::new(),
                ty: None,
            });
            continue;
        };
        let id = parameter.get_type(architecture);
        let mut ty = inferred_type(types, id).filter(|t| !t.is_void());
        if parameter.is_hidden_return(architecture) || parameter.is_indirect_storage(architecture) {
            ty = None;
        }
        if ty.is_none() {
            result.unsupported.push(format!(
                "Unsupported parameter {} type/storage: {}",
                i + 1,
                type_description(types, id)
            ));
        }
        let name = parameter.get_name(architecture);
        let name = if name.len() <= 256 {
            name.to_owned()
        } else {
            String::new()
        };
        result.parameters.push(InferredParameter { name, ty });
    }
    result
}

fn preflight(
    architecture: &mut Architecture,
    pieces: &PrototypePieces,
) -> Result<Vec<ParameterPieces>, String> {
    let model = pieces.model.ok_or("Missing default calling convention")?;
    let mut storage = Vec::new();
    assign_storage_glb(model, pieces, &mut storage, false, architecture)
        .map_err(|e| e.to_string())?;
    let expected = std::iter::once(pieces.outtype.ok_or("Missing output type")?)
        .chain(pieces.intypes.iter().copied());
    if storage.len() != pieces.intypes.len() + 1
        || storage.iter().zip(expected).any(|(p, tp)| {
            p.tp != Some(tp)
                || p.flags & (ParameterPieces::HIDDENRETPARM | ParameterPieces::INDIRECTSTORAGE)
                    != 0
                || (architecture.types.as_ref().unwrap().get(tp).get_metatype()
                    != TypeMetatype::Void
                    && p.addr.is_invalid())
        })
    {
        return Err(
            "Signature requires unsupported hidden, indirect, or unassigned storage".into(),
        );
    }
    Ok(storage)
}

fn install_prepared(
    architecture: &mut Architecture,
    symbol: ghidra_decompiler::database::SymbolId,
    pieces: &PrototypePieces,
    storage: &[ParameterPieces],
) -> Result<(), String> {
    architecture
        .with_function(symbol, |data, architecture| {
            if data.is_proc_started() {
                architecture.clear_analysis(data);
            }
            let proto = data.get_func_proto_mut();
            // Previous inference errors must not survive a complete replacement.
            proto.set_input_errors(false);
            proto.set_output_errors(false);
            proto.set_pieces(pieces, architecture)?;
            if proto.has_input_errors()
                || proto.has_output_errors()
                || proto.num_params(architecture) as usize != pieces.intypes.len()
                || proto.get_output_type(architecture) != pieces.outtype.unwrap()
                || proto.is_dotdotdot()
                || proto.get_model() != pieces.model
            {
                return Err(Error::Lowlevel(
                    "Engine did not accept the complete signature".into(),
                ));
            }
            if proto.get_output_ref().is_none_or(|p| {
                p.is_hidden_return(architecture)
                    || p.is_indirect_storage(architecture)
                    || p.get_address(architecture) != storage[0].addr
            }) {
                return Err(Error::Lowlevel(
                    "Engine returned unsupported return storage".into(),
                ));
            }
            for (i, &ty) in pieces.intypes.iter().enumerate() {
                let param = proto
                    .get_param(i as i32, architecture)
                    .ok_or_else(|| Error::Lowlevel("Missing applied parameter".into()))?;
                if param.get_type(architecture) != ty
                    || param.get_name(architecture) != pieces.innames[i]
                    || param.is_hidden_return(architecture)
                    || param.is_indirect_storage(architecture)
                    || param.get_address(architecture) != storage[i + 1].addr
                {
                    return Err(Error::Lowlevel(
                        "Engine changed signature parameter type, name, or storage".into(),
                    ));
                }
                param.set_type_lock(true, architecture);
                param.set_name_lock(true, architecture);
            }
            proto.set_input_lock(true, architecture);
            proto.set_output_lock(true, architecture);
            proto.set_model_lock(true);
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Storage of each declared parameter, with its type size in bytes.
type ParameterStorage = Vec<(Address, u64)>;

/// Every register input the decompiler saw must lie inside a declared
/// parameter's storage. Segment, stack and return-address registers are
/// execution context, never C arguments.
fn inputs_agree(
    architecture: &Architecture,
    storage: &[(Address, u64)],
    evidence: &crate::debug_info::abi::Evidence,
) -> Result<(), String> {
    if !evidence.complete {
        return Err("Incomplete ABI evidence".into());
    }
    let translate = architecture
        .translate
        .as_ref()
        .ok_or("Missing translator")?;
    for (address, size) in &evidence.inputs {
        let name = translate.get_register_name(
            address.get_space().ok_or("Missing register space")?,
            address.get_offset(),
            *size,
        );
        if matches!(
            name.as_str(),
            "FS_OFFSET"
                | "GS_OFFSET"
                | "tpidr_el0"
                | "TPIDR_EL0"
                | "RSP"
                | "ESP"
                | "RIP"
                | "EIP"
                | "sp"
                | "SP"
                | "x30"
                | "ra"
        ) {
            continue;
        }
        let inside = storage.iter().any(|(start, length)| {
            start
                .get_space()
                .zip(address.get_space())
                .is_some_and(|(a, b)| std::sync::Arc::ptr_eq(a, b))
                && address
                    .get_offset()
                    .checked_sub(start.get_offset())
                    .and_then(|delta| delta.checked_add(u64::try_from(*size).ok()?))
                    .is_some_and(|end| end <= *length)
        });
        if !inside {
            return Err(format!(
                "Unlocked inputs disagree with default ABI: {name} size {size}"
            ));
        }
    }
    Ok(())
}

fn parameter_storage(
    architecture: &Architecture,
    storage: &[ParameterPieces],
) -> Result<ParameterStorage, String> {
    let types = architecture.types.as_ref().ok_or("Missing types")?;
    storage
        .iter()
        .skip(1)
        .map(|p| {
            let size = types.get(p.tp.ok_or("Missing argument type")?).get_size();
            Ok((
                p.addr.clone(),
                u64::try_from(size).map_err(|_| "Invalid argument size")?,
            ))
        })
        .collect()
}

/// x86-32 only: the callee's proven `ret N` must match the default model.
fn stack_pop_agrees(
    architecture: &Architecture,
    pieces: &PrototypePieces,
    storage: &[ParameterPieces],
    extra_pop: i32,
) -> Result<(), String> {
    let model = &architecture.proto_models[pieces.model.ok_or("Missing model")?];
    let expected = if model.get_extra_pop()
        == ghidra_decompiler::fspec::ProtoModel::EXTRAPOP_UNKNOWN
        && model.get_name() == "__stdcall"
    {
        // stdcall's pop is prototype-dependent. AssignStorage already
        // proved the ABI storage; include every padded stack argument.
        let mut end = 4u64;
        for piece in storage.iter().skip(1) {
            if piece
                .addr
                .get_space()
                .is_some_and(|s| s.get_name() == "stack")
            {
                let size = architecture
                    .types
                    .as_ref()
                    .unwrap()
                    .get(piece.tp.ok_or("Missing argument type")?)
                    .get_size();
                let size = u64::try_from(size).map_err(|_| "Invalid argument size")?;
                let padded = size
                    .checked_add(3)
                    .map(|n| n & !3)
                    .ok_or("Stack pop overflow")?;
                end = end.max(
                    piece
                        .addr
                        .get_offset()
                        .checked_add(padded)
                        .ok_or("Stack pop overflow")?,
                );
            }
        }
        i32::try_from(end).map_err(|_| "Stack pop overflow")?
    } else {
        model.get_extra_pop()
    };
    if extra_pop != expected {
        return Err(format!(
            "Return stack adjustment disagrees with default ABI: actual {extra_pop}, expected {expected}"
        ));
    }
    Ok(())
}

fn function_symbol(
    architecture: &mut Architecture,
    entry: u64,
) -> Result<ghidra_decompiler::database::SymbolId, String> {
    let space = architecture
        .manager
        .get_default_code_space()
        .ok_or("Missing code space")?;
    let address = Address::new(space, entry);
    let db = architecture.symboltab_ref().map_err(|e| e.to_string())?;
    db.scope_query_function(
        db.get_global_scope().ok_or("Missing global scope")?,
        &address,
    )
    .ok_or_else(|| "Missing function".into())
}

/// A function prototype as it was before a debug install. The engine keeps
/// analysis facts (flags, stack adjustment, effects) in the prototype; an
/// exact copy is the only safe way back to inference.
pub(crate) struct SavedPrototype(ghidra_decompiler::fspec::FuncProto, PrototypePieces);

/// DWARF uses conservative default-model storage checks with a register veto.
/// `extra_pop` (x86-32) and `inputs` are checked when supplied; a pending
/// install defers `inputs` to [`installed_inputs_agree`] on its own render.
pub(crate) fn install_debug(
    architecture: &mut Architecture,
    entry: u64,
    pieces: PrototypePieces,
    registers: &[Option<u16>],
    abi: &str,
    extra_pop: Option<i32>,
    inputs: Option<&crate::debug_info::abi::Evidence>,
) -> Result<SavedPrototype, String> {
    if registers.len() != pieces.intypes.len()
        || abi.starts_with("RISCV:") && registers.iter().any(Option::is_none)
    {
        // For RISC-V a missing location, an expression with more than one
        // operation, and a range that omits the entry are all unproven.
        return Err("Incomplete DWARF parameter locations".into());
    }
    let storage = preflight(architecture, &pieces)?;
    if let Some(evidence) = inputs {
        inputs_agree(
            architecture,
            &parameter_storage(architecture, &storage)?,
            evidence,
        )?;
    }
    if let Some(extra_pop) = extra_pop {
        stack_pop_agrees(architecture, &pieces, &storage, extra_pop)?;
    }
    let translate = architecture
        .translate
        .as_ref()
        .ok_or("Missing translator")?;
    let check = |index: usize, number: u16| -> Result<(), String> {
        let name = crate::debug_info::abi::register(abi, number)
            .ok_or("Unsupported DWARF entry register")?;
        let actual = translate.get_register(&name).map_err(|e| e.to_string())?;
        let expected = &storage[index].addr;
        if expected.get_offset() != actual.offset
            || expected.get_space().is_none_or(|s| {
                actual
                    .space
                    .as_ref()
                    .is_none_or(|a| !std::sync::Arc::ptr_eq(s, a))
            })
        {
            return Err("DWARF entry register disagrees with ABI".into());
        }
        Ok(())
    };
    if abi.starts_with("RISCV:") {
        // Debug locks use set_pieces, so its default compiler allocation
        // must match the psABI independently of any producer-supplied
        // locations. Manual overrides have a separate explicit storage path.
        let types = architecture.types.as_ref().ok_or("Missing types")?;
        let mut next_int = 10;
        let mut next_fp = 42;
        for (index, piece) in storage.iter().enumerate() {
            let ty = types.get(piece.tp.ok_or("Missing RISC-V scalar")?);
            let size = ty.get_size();
            let (next, end) = match ty.get_metatype() {
                TypeMetatype::Void if index == 0 => continue,
                TypeMetatype::Float if matches!(size, 4 | 8) => (&mut next_fp, 50),
                TypeMetatype::Int | TypeMetatype::Uint | TypeMetatype::Bool | TypeMetatype::Ptr
                    if size > 0 && size <= types.get_size_of_pointer() =>
                {
                    (&mut next_int, 18)
                }
                _ => return Err("Unsupported RISC-V debug prototype storage".into()),
            };
            if *next == end {
                return Err("RISC-V debug prototype requires stack or alternate storage".into());
            }
            check(index, *next)?;
            // The result uses an independent, initially empty bank.
            if index != 0 {
                *next += 1;
            }
        }
    }
    for (i, reg) in registers.iter().enumerate() {
        if let Some(reg) = reg {
            check(i + 1, *reg)?;
        }
    }
    let symbol = function_symbol(architecture, entry)?;
    let saved = architecture
        .with_function(symbol, |data, architecture| {
            let mut saved = ghidra_decompiler::fspec::FuncProto::new();
            saved.copy(data.get_func_proto())?;
            let mut pieces = PrototypePieces {
                model: None,
                name: String::new(),
                outtype: None,
                intypes: vec![],
                innames: vec![],
                first_var_arg_slot: -1,
            };
            data.get_func_proto_mut()
                .get_pieces(&mut pieces, architecture);
            Ok(SavedPrototype(saved, pieces))
        })
        .map_err(|e| e.to_string())?;
    // Preflight completes before prototype mutation. Post-install verification uses
    // the same path as applied user signatures.
    match install_prepared(architecture, symbol, &pieces, &storage) {
        Ok(()) => Ok(saved),
        Err(error) => {
            restore(architecture, symbol, &saved)?;
            Err(error)
        }
    }
}

/// Additional veto from a locked render. Independent unlocked evidence is
/// checked before installation: locks can erase return-dependent input uses.
pub(crate) fn installed_inputs_agree(
    architecture: &mut Architecture,
    entry: u64,
    evidence: &crate::debug_info::abi::Evidence,
) -> Result<(), String> {
    let symbol = function_symbol(architecture, entry)?;
    let mut storage = Vec::new();
    architecture
        .with_function(symbol, |data, architecture| {
            let proto = data.get_func_proto_mut();
            for i in 0..proto.num_params(architecture) {
                let Some(param) = proto.get_param(i, architecture) else {
                    return Err(Error::Lowlevel("Missing installed parameter".into()));
                };
                let size = architecture
                    .types
                    .as_ref()
                    .ok_or_else(|| Error::Lowlevel("Missing types".into()))?
                    .get(param.get_type(architecture))
                    .get_size();
                storage.push((param.get_address(architecture), size));
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    let storage = storage
        .into_iter()
        .map(|(address, size)| {
            u64::try_from(size)
                .map(|size| (address, size))
                .map_err(|_| "Invalid argument size".to_string())
        })
        .collect::<Result<ParameterStorage, _>>()?;
    inputs_agree(architecture, &storage, evidence)
}

/// Removes a debug prototype, restoring the prototype saved before it.
pub(crate) fn uninstall_debug(
    architecture: &mut Architecture,
    entry: u64,
    saved: &SavedPrototype,
) -> Result<(), String> {
    let symbol = function_symbol(architecture, entry)?;
    restore(architecture, symbol, saved)
}

/// Unlocks and removes the installed parameters (their scope symbols), then
/// copies back everything else the prototype held before the install.
fn restore(
    architecture: &mut Architecture,
    symbol: ghidra_decompiler::database::SymbolId,
    saved: &SavedPrototype,
) -> Result<(), String> {
    architecture
        .with_function(symbol, |data, arch| {
            let proto = data.get_func_proto_mut();
            for i in 0..proto.num_params(arch) {
                if let Some(p) = proto.get_param(i, arch) {
                    p.set_type_lock(false, arch);
                    p.set_name_lock(false, arch);
                }
            }
            proto.set_input_lock(false, arch);
            proto.set_output_lock(false, arch);
            proto.set_model_lock(false);
            proto.clear_input(arch);
            proto.clear_unlocked_output(arch)?;
            proto.copy(&saved.0)?;
            // copy shares symbol-backed scope; rebuild from owned pre-install
            // pieces after removing installed symbols, rather than that scope.
            proto.update_all_types(&saved.1, arch)?;
            proto.set_input_lock(false, arch);
            proto.set_output_lock(false, arch);
            proto.set_model_lock(saved.0.is_model_locked());
            arch.clear_analysis(data);
            Ok(())
        })
        .map_err(|e| e.to_string())
}
