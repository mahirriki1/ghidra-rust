//! Refine one linked call's effect before SSA. Keep the callee's prototype,
//! the architecture's calling convention and the call's argument trials intact.

use crate::signatures::MAX_PARAMETERS;
use ghidra_decompiler::{
    architecture::Architecture,
    fspec::{
        ATTRIB_MODELLOCK, ATTRIB_VOIDLOCK, ELEM_PROTOTYPE, ELEM_RETURNSYM, ELEM_UNAFFECTED,
        EffectRecord, FuncCallSpecs, FuncProto, ParamEntry, ParamListKind, ProtoModel,
        ProtoParameter,
    },
    marshal::{ATTRIB_TYPELOCK, Decoder, Encoder, PackedDecode, PackedEncode},
    pcoderaw::VarnodeData,
    types::TypeClass,
};

pub(super) fn mark_rax(
    spec: &mut FuncCallSpecs,
    arch: &mut Architecture,
    rax: &VarnodeData,
) -> bool {
    // Only change effects before the first SSA pass registers output trials.
    if spec.is_output_active() && spec.get_active_output().get_num_trials() != 0 {
        return false;
    }
    let Some(proto) = with_preserved_rax(spec, arch, rax) else {
        return false;
    };
    spec.proto = proto;
    true
}

// The Win64 model auto-kills every potential return. Its only other output
// is the low 4 or 8 bytes of XMM0, which must remain explicitly killed.
// Exclusion entries let Heritage guard their subranges in wider vectors.
fn win64_explicit_kills(model: &ProtoModel, arch: &Architecture, rax: &VarnodeData) -> bool {
    let Some(outputs) = model.get_output() else {
        return false;
    };
    let [float, integer] = outputs.get_entry() else {
        return false;
    };
    let Ok(xmm0) = arch.translator().and_then(|t| t.get_register("XMM0")) else {
        return false;
    };
    let slot = |entry: &ParamEntry, register: &VarnodeData, min_size, class| {
        entry.is_exclusion()
            && entry.get_join_record().is_none()
            && entry.get_type() == class
            && entry.get_min_size() == min_size
            && entry.get_size() == 8
            && entry.justified_contain(&register.get_addr(), 8) == 0
    };
    model.get_name() == "__fastcall"
        && outputs.get_kind() == ParamListKind::StandardOut
        && outputs.is_auto_killed_by_call()
        && slot(integer, rax, 1, TypeClass::General)
        && slot(float, &xmm0, 4, TypeClass::Float)
        && xmm0.size == 16
        && model.has_effect(&xmm0.get_addr(), 16) == EffectRecord::KILLEDBYCALL
}

fn with_preserved_rax(
    spec: &FuncCallSpecs,
    arch: &mut Architecture,
    rax: &VarnodeData,
) -> Option<FuncProto> {
    // Decoding resets prototype flags. Admit ordinary default-ABI calls only.
    // Comparable flags cover variadics, constructors, destructors and 'this'.
    let model = arch.proto_models.try_get(arch.defaultfp?)?;
    if spec.get_model() != arch.defaultfp
        || model.is_unknown()
        || model.is_merged()
        || model.has_this_pointer()
        || model.get_inject_upon_entry() >= 0
        || model.get_inject_upon_return() >= 0
        || spec.get_comparable_flags() != 0
        || spec.is_inline()
        || spec.get_inject_id() >= 0
        || spec.is_no_return()
        || spec.is_override()
        || spec.has_custom_storage()
        || spec.has_input_errors()
        || spec.has_output_errors()
        || spec.is_paramshift_applied()
        || spec.get_paramshift() != 0
        || spec.is_bad_jump_table()
        || spec.is_stack_output_lock()
        || spec.get_extra_pop() != model.get_extra_pop()
    {
        return None;
    }

    // A default void placeholder and an explicitly locked void are both
    // compatible. Never discard a typed return, including a locked one.
    let output = spec.get_output_ref()?;
    let ProtoParameter::Basic(value) = output else {
        return None;
    };
    let count = spec.num_params(arch);
    if usize::try_from(count).ok()? > MAX_PARAMETERS
        || value.get_type() != arch.types.as_mut()?.get_type_void().ok()?
        || !value.get_address().is_invalid()
        || value.is_hidden_return()
        || value.is_indirect_storage()
    {
        return None;
    }

    // The pinned engine returns the model's slices only when there are no
    // local overrides. Never merge into or replace an existing override.
    if !std::ptr::eq(spec.get_effects(arch), model.get_effects())
        || !std::ptr::eq(spec.get_trash(arch), model.get_trash())
        || rax.size != 8
        || *rax != arch.translator().ok()?.get_register("RAX").ok()?
    {
        return None;
    }
    let killed = EffectRecord::from_varnode_data(rax, EffectRecord::KILLEDBYCALL);
    let slot = model.get_effects().iter().position(|e| *e == killed)?;
    let preserved = EffectRecord::from_varnode_data(rax, EffectRecord::UNAFFECTED);
    let auto = spec.is_auto_killed_by_call(arch);
    let use_explicit_kills = spec.is_output_active() && auto;
    if use_explicit_kills && (value.is_type_locked() || !win64_explicit_kills(model, arch, rax)) {
        return None;
    }

    let mut proto = FuncProto::new();
    proto.copy(&spec.proto).ok()?;
    // FuncProto::copy omits this analysis state.
    proto.set_return_bytes_consumed(spec.get_return_bytes_consumed());
    // Exclude indirect returns and sparse parameter lists before the
    // engine's lock queries, which require fully populated storage.
    for index in 0..count {
        if proto.get_param(index, arch)?.is_hidden_return(arch) {
            return None;
        }
    }
    let input_locked = proto.is_input_locked(arch);

    // FuncProto has no effect setter. Its packed decoder accepts an effect
    // override and requires a return symbol. Omit the input list to keep the
    // cloned parameters and their storage, names and individual locks.
    let mut packed = PackedEncode::new();
    packed.open_element(ELEM_PROTOTYPE);
    packed.write_bool(ATTRIB_MODELLOCK, spec.is_model_locked());
    packed.write_bool(ATTRIB_VOIDLOCK, input_locked && count == 0);
    packed.open_element(ELEM_RETURNSYM);
    packed.write_bool(ATTRIB_TYPELOCK, value.is_type_locked());
    value
        .get_address()
        .encode_size(&mut packed, value.get_size(arch))
        .ok()?;
    arch.types
        .as_ref()?
        .get(value.get_type())
        .encode_ref(&mut packed, arch)
        .ok()?;
    packed.close_element(ELEM_RETURNSYM);
    packed.open_element(ELEM_UNAFFECTED);
    preserved.encode(&mut packed).ok()?;
    packed.close_element(ELEM_UNAFFECTED);
    packed.close_element(ELEM_PROTOTYPE);

    let manager = arch.manager.clone();
    let mut decoder = PackedDecode::new(Some(&manager));
    decoder.ingest_stream(packed.as_bytes()).ok()?;
    proto.decode(&mut decoder, arch).ok()?;
    // Decoding retains the copied model ID but clears its automatic flags.
    // Reapplying Win64's auto-kill would mask the RAX exception during SSA.
    if !use_explicit_kills {
        proto.set_model(spec.get_model(), arch);
    }
    *proto.get_output()? = output.clone();

    let before = spec.get_effects(arch);
    let after = proto.get_effects(arch);
    if after.len() != before.len()
        || after[slot] != preserved
        || after[..slot] != before[..slot]
        || after[slot + 1..] != before[slot + 1..]
        || proto.get_model() != spec.get_model()
        || proto.get_extra_pop() != spec.get_extra_pop()
        || proto.is_model_locked() != spec.is_model_locked()
        || proto.is_auto_killed_by_call(arch) != (auto && !use_explicit_kills)
        || proto.is_input_locked(arch) != input_locked
    {
        return None;
    }
    Some(proto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidra_decompiler::{
        address::Address, fspec::PrototypePieces, funcdata::Funcdata, opcodes::OpCode,
        program::Program, types::TypeMetatype,
    };

    fn call(arch: &mut Architecture) -> FuncCallSpecs {
        let pc = Address::new(arch.manager.get_default_code_space().unwrap(), 0x1000);
        let mut data = Funcdata::new("", "", None, &pc, None, 6, arch).unwrap();
        let op = data.new_op(1, &pc);
        data.op_set_opcode(op, OpCode::Call, arch);
        let target = data.new_code_ref(&pc.add(6), arch);
        data.op_set_input(op, target, 0).unwrap();
        let mut spec = FuncCallSpecs::new(op, &data);
        let void = arch.types.as_mut().unwrap().get_type_void().unwrap();
        spec.set_internal(arch.defaultfp.unwrap(), void, arch);
        spec
    }

    #[test]
    fn preserves_signature_and_consumption_without_changing_other_calls() {
        let mut program =
            Program::from_raw_bytes(vec![0xc3], "x86:LE:64:default:gcc", 0x1000).unwrap();
        let arch = program.architecture();
        let mut spec = call(arch);
        let other = call(arch);
        let rax = arch.translator().unwrap().get_register("RAX").unwrap();
        let types = arch.types.as_mut().unwrap();
        let uint = types.get_base(4, TypeMetatype::Uint).unwrap();
        let ptr = types.get_type_pointer(8, uint, 1).unwrap();
        let pieces = PrototypePieces {
            model: arch.defaultfp,
            outtype: Some(types.get_type_void().unwrap()),
            intypes: vec![ptr],
            innames: vec!["flag".into()],
            first_var_arg_slot: -1,
            ..Default::default()
        };
        spec.set_pieces(&pieces, arch).unwrap();
        let storage = spec.get_param(0, arch).unwrap().get_address(arch);
        spec.set_input_bytes_consumed(1, 8);
        spec.set_return_bytes_consumed(4);

        assert!(mark_rax(&mut spec, arch, &rax));
        assert_eq!(
            spec.has_effect(&rax.get_addr(), 8, arch),
            EffectRecord::UNAFFECTED
        );
        assert_eq!(
            other.has_effect(&rax.get_addr(), 8, arch),
            EffectRecord::KILLEDBYCALL
        );
        assert!(
            spec.is_input_locked(arch) && spec.is_output_locked(arch) && spec.is_model_locked()
        );
        assert_eq!(spec.get_model(), pieces.model);
        assert_eq!(Some(spec.get_output_type(arch)), pieces.outtype);
        assert_eq!(spec.get_input_bytes_consumed(1), 8);
        assert_eq!(spec.get_return_bytes_consumed(), 4);
        let arg = spec.get_param(0, arch).unwrap();
        assert_eq!(arg.get_name(arch), "flag");
        assert_eq!(arg.get_type(arch), ptr);
        assert_eq!(arg.get_address(arch), storage);
        assert!(!mark_rax(&mut spec, arch, &rax));
    }

    #[test]
    fn skips_nonvoid_and_special_prototypes() {
        let mut program =
            Program::from_raw_bytes(vec![0xc3], "x86:LE:64:default:gcc", 0x1000).unwrap();
        let arch = program.architecture();
        let mut spec = call(arch);
        let rax = arch.translator().unwrap().get_register("RAX").unwrap();
        spec.set_no_return(true);
        assert!(!mark_rax(&mut spec, arch, &rax));
        assert!(spec.is_no_return());
        spec.set_no_return(false);
        let uint = arch
            .types
            .as_mut()
            .unwrap()
            .get_base(4, TypeMetatype::Uint)
            .unwrap();
        let pieces = PrototypePieces {
            model: arch.defaultfp,
            outtype: Some(uint),
            first_var_arg_slot: -1,
            ..Default::default()
        };
        spec.set_pieces(&pieces, arch).unwrap();
        assert!(!mark_rax(&mut spec, arch, &rax));
        assert_eq!(spec.get_output_type(arch), uint);
        assert!(spec.is_output_locked(arch));
        assert_eq!(
            spec.has_effect(&rax.get_addr(), 8, arch),
            EffectRecord::KILLEDBYCALL
        );
    }

    #[test]
    fn windows_preserves_rax_without_losing_floating_point_returns() {
        let mut program =
            Program::from_raw_bytes(vec![0xc3], "x86:LE:64:default:windows", 0x1000).unwrap();
        let arch = program.architecture();
        let mut spec = call(arch);
        let rax = arch.translator().unwrap().get_register("RAX").unwrap();
        let xmm = arch.translator().unwrap().get_register("XMM0").unwrap();
        spec.init_active_output();
        assert!(spec.is_auto_killed_by_call(arch));
        assert!(mark_rax(&mut spec, arch, &rax));
        assert!(spec.is_output_active());
        assert!(!spec.is_auto_killed_by_call(arch));
        assert_eq!(spec.get_model(), arch.defaultfp);
        assert_eq!(
            spec.has_effect(&rax.get_addr(), 8, arch),
            EffectRecord::UNAFFECTED
        );
        for size in [4, 8, 16] {
            assert_eq!(
                spec.has_effect(&xmm.get_addr(), size, arch),
                EffectRecord::KILLEDBYCALL
            );
        }
        // Heritage handles a wider vector by extracting its return slot.
        for size in [16, 32, 64] {
            let mut slot = VarnodeData::default();
            assert_eq!(
                spec.characterize_as_output(&xmm.get_addr(), size, arch),
                ParamEntry::CONTAINED_BY
            );
            assert!(spec.get_biggest_contained_output(&xmm.get_addr(), size, &mut slot, arch));
            assert_eq!(slot.get_addr(), xmm.get_addr());
            assert_eq!(slot.size, 8);
        }
    }

    #[test]
    fn windows_keeps_existing_output_trials_and_accepts_locked_void() {
        let mut program =
            Program::from_raw_bytes(vec![0xc3], "x86:LE:64:default:windows", 0x1000).unwrap();
        let arch = program.architecture();
        let mut spec = call(arch);
        let rax = arch.translator().unwrap().get_register("RAX").unwrap();
        spec.init_active_output();
        spec.get_active_output().register_trial(&rax.get_addr(), 8);
        assert!(!mark_rax(&mut spec, arch, &rax));
        assert!(spec.is_output_active());
        assert_eq!(spec.get_active_output().get_num_trials(), 1);
        assert_eq!(
            spec.has_effect(&rax.get_addr(), 8, arch),
            EffectRecord::KILLEDBYCALL
        );
        let mut spec = call(arch);
        spec.set_input_lock(true, arch);
        spec.set_output_lock(true, arch);
        assert!(mark_rax(&mut spec, arch, &rax));
        assert!(spec.is_input_locked(arch) && spec.is_output_locked(arch));
        assert!(!spec.is_output_active());
        assert_eq!(
            spec.has_effect(&rax.get_addr(), 8, arch),
            EffectRecord::UNAFFECTED
        );
    }
}
