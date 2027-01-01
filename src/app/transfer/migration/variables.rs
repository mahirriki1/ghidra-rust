use super::*;
use crate::{
    semantic::LocalStorage,
    signatures::{CallingConvention, SignatureParameter, SignatureType, StoragePlan},
};

pub(super) struct Change {
    pc: u64,
    pub(super) node: Element,
}

pub(super) fn collect(
    root: &Element,
    map: &mapping::Mapping,
    verified: bool,
    plan: &mut Plan,
) -> Result<(), String> {
    let functions = || root.all("FUNCTIONS").flat_map(|m| m.all("FUNCTION"));
    let mut entries = BTreeMap::<u64, usize>::new();
    for f in functions() {
        if let Some(pc) = map.map(f.pc("ENTRY_POINT")) {
            *entries.entry(pc).or_default() += 1;
        }
    }
    for f in functions() {
        let mut stacks = BTreeMap::new();
        for n in f.all("LOCAL") {
            if let Some(off) = n.pc("OFFSET") {
                *stacks.entry(off).or_insert(0) += 1;
            }
        }
        for n in &f.children {
            match n.tag.as_str() {
                "PROTOTYPE" | "LOCAL" => {}
                "TYPEINFO_CMT" | "REGISTER_VAR" | "STACK_FRAME" | "RETURN_TYPE" | "PARAMETER" => {
                    plan.skip("Standard XML lacks verified storage or lifetime");
                    continue;
                }
                _ => continue,
            }
            if !verified {
                plan.skip("Signature or local needs matching SHA-256 and ABI");
                continue;
            }
            let Some(pc) = map.map(f.pc("ENTRY_POINT")) else {
                plan.skip("Unmapped function");
                continue;
            };
            if entries[&pc] != 1 {
                plan.skip("Duplicate function entry");
                continue;
            }
            if n.tag == "LOCAL" {
                if n.get("STORAGE") != "stack"
                    || n.num("FIRST") != Some(0)
                    || n.pc("OFFSET").is_none_or(|o| stacks[&o] != 1)
                {
                    plan.skip("Ambiguous stack, register or partial-lifetime local");
                    continue;
                }
            } else if f.one("PROTOTYPE").is_err()
                || n.get("CUSTOM") != "false"
                || n.get("VARARGS") != "false"
                || n.children.len() > signatures::MAX_PARAMETERS + 1
            {
                plan.skip("Duplicate, custom-storage, variadic or oversized prototype");
                continue;
            }
            if plan.variables.len() >= MAX_FIELDS {
                return Err("Too many variable edits".into());
            }
            plan.variables.push(Change {
                pc,
                node: n.clone(),
            });
        }
    }
    Ok(())
}

fn signature_type(
    n: &Element,
    app: &DesktopApp,
    definitions: &types::Definitions,
) -> Result<SignatureType, String> {
    let mut ty = n.get("DATATYPE").trim();
    if n.attrs.contains_key("UNSUPPORTED")
        || n.get("DATATYPE_NAMESPACE").len() > 1024
        || ty.len() > 128
    {
        return Err("Requires a supported native scalar or pointer".into());
    }
    let mut pointer_depth = 0;
    while let Some(base) = ty.strip_suffix('*') {
        ty = base.trim_end();
        pointer_depth += 1;
    }
    let base = definitions.base(&app.types, n.get("DATATYPE_NAMESPACE"), ty)?;
    let t = SignatureType {
        base,
        pointer_depth,
    };
    t.validate()?;
    Ok(t)
}
// The engine prints the full argument register plus a low byte count.
// Ghidra instead names the corresponding subregister (e.g. ECX).
fn register_storage(arg: &Element, abi: Abi, size: u32) -> Result<String, String> {
    let name = arg.get("REGISTER");
    if name.is_empty() || name.len() > 32 {
        return Err("Invalid argument register".into());
    }
    if matches!(abi, Abi::X64Windows | Abi::X64Gcc | Abi::X64Darwin) {
        for (offset, aliases) in [
            (0x08, ["CL", "CX", "ECX", "RCX"]),
            (0x10, ["DL", "DX", "EDX", "RDX"]),
            (0x30, ["SIL", "SI", "ESI", "RSI"]),
            (0x38, ["DIL", "DI", "EDI", "RDI"]),
            (0x80, ["R8B", "R8W", "R8D", "R8"]),
            (0x88, ["R9B", "R9W", "R9D", "R9"]),
        ] {
            if let Some(index) = aliases.iter().position(|n| n.eq_ignore_ascii_case(name)) {
                if size != 1 << index || arg.pc("OFFSET") != Some(offset) {
                    return Err("Register width or offset mismatch".into());
                }
                return Ok(format!("{}:{size}", aliases[3]));
            }
        }
    }
    Ok(format!("{name}:{size}"))
}

pub(super) fn proposed(
    app: &DesktopApp,
    function: u64,
    n: &Element,
    definitions: &types::Definitions,
) -> Result<FunctionSignature, String> {
    let abi = signatures::layout_abi(app.info.as_ref().ok_or(STALE)?)?;
    let convention = match n.get("CONVENTION") {
        "default" | "__default" => CallingConvention::Default,
        name => CallingConvention::choices(abi)
            .iter()
            .rev()
            .copied()
            .find(|c| c.model(abi) == Ok(name))
            .ok_or_else(|| format!("Unsupported convention {name}"))?,
    };
    let mut parameters = vec![];
    for arg in n.all("PARAMETER") {
        parameters.push(SignatureParameter {
            name: arg.get("NAME").into(),
            ty: signature_type(arg, app, definitions)?,
        });
    }
    let mut sig = FunctionSignature {
        function,
        engine: signatures::SIGNATURE_FINGERPRINT.into(),
        abi: abi.language().into(),
        arguments: Default::default(),
        type_context: String::new(),
        convention,
        return_type: signature_type(n.one("RETURN_TYPE")?, app, definitions)?,
        parameters,
    };
    sig.bind_types(&app.types)?;
    sig.validate()?;
    let plan = StoragePlan::for_signature(&sig, &app.types, abi)?;
    let mut layouts = app.types.store().layouts(abi);
    for (index, arg) in n.all("PARAMETER").enumerate() {
        let size = layouts.of(&sig.parameters[index].ty.ty())?.size;
        if arg.num("SIZE") != Some(size.into()) {
            return Err("Parameter size mismatch".into());
        }
        let location = match arg.get("STORAGE") {
            "register" => register_storage(arg, abi, size)?,
            "stack" => format!(
                "Stack +{:#x}",
                arg.pc("OFFSET").ok_or("Missing stack offset")?
            ),
            _ => return Err("Unsupported storage".into()),
        };
        if plan
            .parameter_storage(index)
            .is_none_or(|s| !s.eq_ignore_ascii_case(&location))
        {
            return Err(format!(
                "Parameter {} storage differs · {location}",
                index + 1
            ));
        }
    }
    Ok(sig)
}

pub(super) fn local(app: &DesktopApp, pc: u64, n: &Element) -> Result<usize, String> {
    if app.code.is_none() || app.saved_analysis || app.view().is_none_or(|v| v.address != pc) {
        return Err("Open and freshly decompile this function first".into());
    }
    let mask = if app.info.as_ref().is_some_and(|i| i.architecture == "x86") {
        u64::from(u32::MAX)
    } else {
        u64::MAX
    };
    let off = n.pc("OFFSET").ok_or("Invalid stack offset")? & mask;
    let mut matches = app.semantics().locals.iter().enumerate().filter(|(_, l)| {
        let id = &l.identity;
        id.function == pc && id.storage == LocalStorage::Stack && id.offset & mask == off
    });
    let (index, l) = matches
        .next()
        .ok_or("No current stack identity at offset")?;
    if matches.next().is_some()
        || l.signature_parameter.is_some()
        || Some(u64::from(l.identity.size)) != n.num("SIZE")
        || l.identity.engine != crate::semantic::local_fingerprint(&app.signature_context())
        || l.identity.verification.is_empty()
    {
        return Err("Ambiguous or mismatched live storage identity".into());
    }
    Ok(index)
}

fn description(s: &FunctionSignature) -> String {
    format!(
        "{:?} {} ({})",
        s.convention,
        s.return_type,
        s.parameters
            .iter()
            .map(|p| format!("{} {}", p.ty, p.name))
            .collect::<Vec<_>>()
            .join(", ")
    )
}
impl Change {
    pub(super) fn show(
        &self,
        app: &mut DesktopApp,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        definitions: &types::Definitions,
    ) -> Result<bool, String> {
        let pc = self.pc;
        let n = &self.node;
        ui.monospace(format!("{pc:#x} · {}", n.tag));
        if function_at(&app.info.as_ref().ok_or(STALE)?.functions, pc).is_none() {
            return Err("No known function at this entry".into());
        }
        if n.tag == "PROTOTYPE" {
            let sig = proposed(app, pc, n, definitions)?;
            let before = app
                .session
                .as_ref()
                .and_then(|s| s.signatures.iter().find(|s| s.function == pc));
            if let Some(old) = before {
                ui.label(format!("Current · {}", description(old)));
            }
            ui.label(format!("Proposed · {}", description(&sig)));
            let plan = StoragePlan::for_signature(
                &sig,
                &app.types,
                signatures::layout_abi(app.info.as_ref().unwrap())?,
            )?;
            ui.label(format!(
                "Return {} · {}",
                plan.return_storage(),
                (0..sig.parameters.len())
                    .filter_map(|i| plan.parameter_storage(i))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            if before == Some(&sig) {
                ui.label("Already applied");
            } else if ui
                .button(if before.is_some() {
                    "Replace manual signature"
                } else {
                    "Apply signature"
                })
                .clicked()
            {
                app.stage_signature(pc, Some(sig), None, ctx)?;
                return Ok(true);
            }
        } else {
            let name = n.get("NAME");
            ui.label(theme::display_label(&crop(
                &format!(
                    "Proposed · {} {} · stack {} · {} bytes",
                    n.get("DATATYPE"),
                    name,
                    n.get("OFFSET"),
                    n.get("SIZE")
                ),
                250,
            )));
            if ui.button("Go to function").clicked() {
                app.navigate(pc, true, ctx);
                return Ok(true);
            }
            let i = local(app, pc, n)?;
            let l = &app.semantics().locals[i];
            ui.label(format!(
                "Current · {} · {:?}",
                l.name,
                app.types.store().local_types().get(&l.identity)
            ));
            if l.name != name && ui.button("Replace local name").clicked() {
                let key = l.identity.clone();
                app.rename_local(&key, name, ctx)?;
                return Ok(true);
            }
            let ty = signature_type(n, app, definitions)?.ty();
            let abi = signatures::layout_abi(app.info.as_ref().unwrap())?;
            if app.types.store().layouts(abi).of(&ty)?.size != l.identity.size {
                return Err("Local type width mismatch".into());
            }
            if ui.button("Review local type…").clicked() {
                app.prefill_local_type(i, Some(ty));
                return Ok(true);
            }
        }
        Ok(false)
    }
}
