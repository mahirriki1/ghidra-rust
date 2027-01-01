//! Resolve a complete signature batch on a fresh worker. Model selection
//! supplies the call effects. Supply the checked pieces explicitly because
//! the pinned engine's automatic allocation can split an ARM aggregate,
//! misclassify a padded SysV record or put a fastcall float in a GPR.
use super::storage::{Location, Storage};
use super::{
    CallingConvention, FunctionSignature, Planner, ProjectTypes, SIGNATURE_FINGERPRINT,
    SignatureBase, SignatureType, StoragePlan, validate_signatures,
};
use crate::decompile::{TypeCache, TypeRegistry};
use crate::model::SignatureStatus;
use crate::type_store::Abi;
use ghidra_decompiler::{
    address::Address,
    architecture::Architecture,
    database::SymbolId,
    error::Error,
    fspec::{FuncProto, ModelId, ParameterPieces, ProtoParameter},
    program::Program,
    types::{TypeId, TypeMetatype},
};

/// Strict stand-alone application for an engine with no project definitions.
/// A worker additionally reuses the type registry from its SyncTypes frames.
pub fn apply(
    program: &mut Program,
    signatures: &[FunctionSignature],
    language: &str,
) -> Result<(), String> {
    let abi = Abi::ALL
        .into_iter()
        .find(|abi| abi.language() == language)
        .ok_or("Unsupported signature language")?;
    apply_batch(program, signatures, abi, None, None)
}

pub(crate) fn apply_replay(
    program: &mut Program,
    signatures: &[FunctionSignature],
    abi: Abi,
    definitions: Option<(ProjectTypes, TypeCache)>,
    unapplied: &mut Vec<SignatureStatus>,
) -> Result<(), String> {
    apply_batch(program, signatures, abi, definitions, Some(unapplied))
}

struct Prepared {
    variadic: bool,
    symbol: SymbolId,
    model: ModelId,
    output: ParameterPieces,
    inputs: Vec<(String, ParameterPieces)>,
    extra_pop: i32,
}

fn apply_batch(
    program: &mut Program,
    signatures: &[FunctionSignature],
    abi: Abi,
    definitions: Option<(ProjectTypes, TypeCache)>,
    mut unapplied: Option<&mut Vec<SignatureStatus>>,
) -> Result<(), String> {
    validate_signatures(signatures)?;
    if program.language_id() != abi.language() {
        return Err("Signature ABI does not match the loaded engine language".into());
    }
    let (types, cache) = match definitions {
        Some((types, cache)) => (types, Some(cache)),
        None => (ProjectTypes::default(), None),
    };
    let mut registry = match cache {
        Some(cache) => TypeRegistry::resume(types.store(), abi, cache),
        None => TypeRegistry::new(types.store(), abi),
    };
    let mut planner = Planner::new(&types, abi);
    let arch = program.architecture();
    let code = arch
        .manager
        .get_default_code_space()
        .ok_or("Missing code address space")?;
    if code.get_word_size() != 1 {
        return Err("Signature application requires byte-addressed code".into());
    }
    let mut prepared = Vec::with_capacity(signatures.len());
    for signature in signatures {
        if signature.engine != SIGNATURE_FINGERPRINT || signature.abi != abi.language() {
            return Err("Saved signature engine or ABI is incompatible".into());
        }
        signature.check_types(&types)?;
        let symbol = super::function_symbol(arch, signature.function)?;
        let address = Address::new(code.clone(), signature.function);
        arch.with_function(symbol, |data, _| {
            if data.get_address() != &address {
                return Err(Error::Lowlevel(
                    "Signature address is not an exact function entry".into(),
                ));
            }
            Ok(())
        })
        .map_err(|e| e.explain().to_owned())?;
        let attempt = planner
            .plan(signature)
            .and_then(|plan| prepare(arch, &mut registry, symbol, signature, abi, plan));
        match (attempt, unapplied.as_deref_mut()) {
            (Ok(value), _) => prepared.push(value),
            (Err(error), Some(status)) => status.push(SignatureStatus {
                function: signature.function,
                reason: error.chars().take(240).collect(),
            }),
            (Err(error), None) => return Err(error),
        }
    }
    // No prototype has been modified until every accepted entry, name,
    // object width and storage location has been resolved. An install error
    // invalidates this Program; the worker protocol discards it.
    for entry in prepared {
        entry.install(arch)?;
    }
    Ok(())
}

fn lower(
    arch: &mut Architecture,
    registry: &mut TypeRegistry<'_>,
    ty: SignatureType,
) -> Result<TypeId, String> {
    use SignatureBase::*;
    // Keep the original engine primitives for v3 signatures so type names
    // and local fingerprints do not change during migration.
    let (size, meta) = match ty.base {
        Void => (0, TypeMetatype::Void),
        I8 => (1, TypeMetatype::Int),
        U8 => (1, TypeMetatype::Uint),
        I16 => (2, TypeMetatype::Int),
        U16 => (2, TypeMetatype::Uint),
        I32 => (4, TypeMetatype::Int),
        U32 => (4, TypeMetatype::Uint),
        I64 => (8, TypeMetatype::Int),
        U64 => (8, TypeMetatype::Uint),
        F32 => (4, TypeMetatype::Float),
        F64 => (8, TypeMetatype::Float),
        Project(_) | Builtin(_) => return registry.assignment(arch, &ty.ty()),
    };
    let types = arch.types_mut().map_err(|e| e.explain().to_owned())?;
    let mut id = if size == 0 {
        types.get_type_void()
    } else {
        types.get_base_no_char(size, meta)
    }
    .map_err(|e| e.explain().to_owned())?;
    for _ in 0..ty.pointer_depth {
        id = types
            .get_type_pointer(types.get_size_of_pointer(), id, 1)
            .map_err(|e| e.explain().to_owned())?;
    }
    Ok(id)
}

fn pointer(arch: &mut Architecture, to: TypeId) -> Result<TypeId, String> {
    let types = arch.types_mut().map_err(|e| e.explain().to_owned())?;
    types
        .get_type_pointer(types.get_size_of_pointer(), to, 1)
        .map_err(|e| e.explain().to_owned())
}

fn prepare(
    arch: &mut Architecture,
    registry: &mut TypeRegistry<'_>,
    symbol: SymbolId,
    signature: &FunctionSignature,
    abi: Abi,
    plan: StoragePlan,
) -> Result<Prepared, String> {
    let name = signature.convention.model(abi)?;
    let model = arch
        .get_model(name)
        .ok_or_else(|| format!("Missing compiler model {name}"))?;
    if signature.convention == CallingConvention::Default && arch.defaultfp != Some(model) {
        return Err("Unexpected default calling convention for this image".into());
    }
    let result = lower(arch, registry, signature.return_type)?;
    let mut inputs = Vec::with_capacity(plan.inputs.len() + usize::from(plan.hidden.is_some()));
    let effective = if let Some(destination) = &plan.hidden {
        let ptr = pointer(arch, result)?;
        let mut hidden = piece(arch, destination, ptr)?;
        hidden.flags |= ParameterPieces::HIDDENRETPARM;
        inputs.push(("rethidden".into(), hidden));
        if plan.output.location == Location::Void {
            arch.types_mut()
                .and_then(|types| types.get_type_void())
                .map_err(|e| e.explain().to_owned())?
        } else {
            ptr
        }
    } else {
        result
    };
    let output = piece(arch, &plan.output, effective)?;
    for (parameter, storage) in signature.parameters.iter().zip(&plan.inputs) {
        let ty = lower(arch, registry, parameter.ty)?;
        let effective = if storage.indirect {
            pointer(arch, ty)?
        } else {
            ty
        };
        inputs.push((parameter.name.clone(), piece(arch, storage, effective)?));
    }
    Ok(Prepared {
        variadic: signature.arguments == super::ArgumentMode::Variadic,
        symbol,
        model,
        output,
        inputs,
        extra_pop: plan.extra_pop,
    })
}

fn piece(arch: &Architecture, storage: &Storage, ty: TypeId) -> Result<ParameterPieces, String> {
    let datatype = arch
        .types
        .as_ref()
        .ok_or("Missing engine type factory")?
        .get(ty);
    let size = datatype.get_size();
    let translate = arch.translate.as_deref().ok_or("Missing translator")?;
    let mut piece = ParameterPieces {
        tp: Some(ty),
        flags: if storage.indirect {
            ParameterPieces::INDIRECTSTORAGE
        } else {
            0
        },
        addr: Address::invalid(),
    };
    match &storage.location {
        Location::Void if datatype.get_metatype() == TypeMetatype::Void => return Ok(piece),
        Location::Void => return Err("Non-void value has no ABI storage".into()),
        Location::Stack(offset) => {
            let space = arch
                .manager
                .get_stack_space()
                .ok_or("Missing stack space")?;
            if space.get_word_size() != 1
                || size <= 0
                || u64::from(*offset)
                    .checked_add(size as u64 - 1)
                    .is_none_or(|end| end > space.get_highest())
            {
                return Err("Invalid stack parameter span".into());
            }
            piece.addr = Address::new(space, u64::from(*offset));
        }
        Location::X87 => {
            let st = translate
                .get_register("ST0")
                .map_err(|e| e.explain().to_owned())?;
            if st.size != 10
                || !matches!(size, 4 | 8)
                || datatype.get_metatype() != TypeMetatype::Float
            {
                return Err("Invalid x87 return value".into());
            }
            piece.addr = arch
                .manager
                .construct_float_extension_address(&st.get_addr(), 10, size)
                .map_err(|e| e.explain().to_owned())?;
        }
        Location::Split(register, offset, rest) => {
            let low = translate
                .get_register(register.name)
                .map_err(|e| e.explain().to_owned())?;
            let stack = arch
                .manager
                .get_stack_space()
                .ok_or("Missing stack space")?;
            if low
                .space
                .as_ref()
                .is_none_or(|s| s.get_name() != "register")
                || low.size != register.bytes
                || *rest == 0
                || *rest > low.size
                || size <= 0
                || low.size.checked_add(*rest) != Some(size as u32)
                || stack.get_word_size() != 1
                || u64::from(*offset) + u64::from(*rest) - 1 > stack.get_highest()
            {
                return Err("Invalid split argument storage".into());
            }
            let high =
                ghidra_decompiler::pcoderaw::VarnodeData::new(stack, u64::from(*offset), *rest);
            piece
                .assign_address_from_pieces(&mut vec![low, high], false, &arch.manager, translate)
                .map_err(|e| e.explain().to_owned())?;
        }
        Location::Registers(registers) => {
            let mut pieces = Vec::with_capacity(registers.len());
            for register in registers {
                let mut vn = translate
                    .get_register(register.name)
                    .map_err(|e| e.explain().to_owned())?;
                if register.bytes == 0
                    || vn.size < register.bytes
                    || vn.space.as_ref().is_none_or(|s| s.get_name() != "register")
                {
                    return Err(format!("Invalid ABI register width for {}", register.name));
                }
                vn.size = register.bytes;
                pieces.push(vn);
            }
            if size <= 0 || pieces.iter().map(|v| v.size).sum::<u32>() != size as u32 {
                return Err("ABI register pieces disagree with the effective type size".into());
            }
            piece
                .assign_address_from_pieces(&mut pieces, false, &arch.manager, translate)
                .map_err(|e| e.explain().to_owned())?;
        }
    }
    if piece.addr.is_invalid() {
        return Err("Engine returned unassigned ABI storage".into());
    }
    Ok(piece)
}

fn matches_piece(actual: &ProtoParameter, expected: &ParameterPieces, arch: &Architecture) -> bool {
    Some(actual.get_type(arch)) == expected.tp
        && actual.get_address(arch) == expected.addr
        && actual.is_hidden_return(arch) == (expected.flags & ParameterPieces::HIDDENRETPARM != 0)
        && actual.is_indirect_storage(arch)
            == (expected.flags & ParameterPieces::INDIRECTSTORAGE != 0)
}

impl Prepared {
    fn install(self, arch: &mut Architecture) -> Result<(), String> {
        arch.with_function(self.symbol, |data, arch| {
            if data.is_proc_started() {
                arch.clear_analysis(data);
            }
            let has_this = arch.proto_models[self.model].has_this_pointer();
            // set_model only sets HAS_THISPTR. Workers always start fresh,
            // but callers of apply can replace a member prototype in place.
            // Reattach its symbol scope at the same pre-entry use point
            // Funcdata uses, retaining inline and no-return behavior.
            let reset = if data.get_func_proto().has_this_pointer() && !has_this {
                let scope = data
                    .get_scope_local()
                    .ok_or_else(|| Error::Lowlevel("Missing function parameter scope".into()))?;
                let mut fresh = FuncProto::new();
                fresh.set_model(Some(self.model), arch);
                fresh.set_scope(scope, &data.get_address().add(-1), arch)?;
                fresh.copy_flow_effects(data.get_func_proto());
                Some(fresh)
            } else {
                None
            };
            let proto = data.get_func_proto_mut();
            proto.set_input_errors(false);
            proto.set_output_errors(false);
            proto.set_input_lock(false, arch);
            proto.set_output_lock(false, arch);
            proto.clear_input(arch);
            if let Some(fresh) = reset {
                *proto = fresh;
            }
            proto.set_model(Some(self.model), arch);
            proto.set_dotdotdot(self.variadic);
            proto.set_extra_pop(self.extra_pop);
            proto.set_output(&self.output, arch)?;
            for (i, (name, piece)) in self.inputs.iter().enumerate() {
                proto.set_param(i as i32, name, piece, arch)?;
            }
            proto.update_this_pointer(arch)?;
            proto.set_input_lock(true, arch);
            proto.set_output_lock(true, arch);
            proto.set_model_lock(true);
            if proto.has_input_errors()
                || proto.has_output_errors()
                || proto.num_params(arch) as usize != self.inputs.len()
                || proto.is_dotdotdot() != self.variadic
                || proto.get_model() != Some(self.model)
                || proto.has_this_pointer() != has_this
                || proto.get_extra_pop() != self.extra_pop
                || proto
                    .get_output_ref()
                    .is_none_or(|p| !matches_piece(p, &self.output, arch))
            {
                return Err(Error::Lowlevel(
                    "Engine changed the return type, storage or convention".into(),
                ));
            }
            for (i, (name, piece)) in self.inputs.iter().enumerate() {
                let p = proto
                    .get_param(i as i32, arch)
                    .ok_or_else(|| Error::Lowlevel("Missing applied parameter".into()))?;
                if !matches_piece(p, piece, arch)
                    || p.get_name(arch) != name
                    || p.is_this_pointer(arch) != (has_this && i == 0)
                {
                    return Err(Error::Lowlevel(
                        "Engine changed a signature parameter, name or storage".into(),
                    ));
                }
                p.set_name_lock(true, arch);
            }
            Ok(())
        })
        .map_err(|e| e.explain().to_owned())
    }
}
