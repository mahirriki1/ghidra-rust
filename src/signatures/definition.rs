//! A named function definition is a template. The address owns the edited
//! copy; named parameter and return types in it remain live project IDs.
use super::{
    CallingConvention, FunctionSignature, MAX_PARAMETERS, MAX_POINTER_DEPTH, ProjectTypes,
    SIGNATURE_FINGERPRINT, SignatureBase, SignatureParameter, SignatureType,
};
use crate::type_store::{Abi, Convention, Kind, Ty, TypeId, TypeRef};

impl CallingConvention {
    /// Interpret a stored C convention in its target's compiler spec. On
    /// x64 ELF the model named __stdcall is System V, not x86 stdcall.
    pub(crate) fn declared(convention: Convention, abi: Abi) -> Result<Self, String> {
        let convention = match convention {
            Convention::Default => CallingConvention::Default,
            Convention::Cdecl
                if matches!(
                    abi,
                    Abi::X64Gcc
                        | Abi::X64Darwin
                        | Abi::X64Windows
                        | Abi::Aarch64Default
                        | Abi::Aarch64Apple
                        | Abi::Aarch64Windows
                        | Abi::Riscv32D
                        | Abi::Riscv64D
                ) =>
            {
                CallingConvention::Default
            }
            Convention::Cdecl => CallingConvention::Cdecl,
            // The Windows x64 spec declares __stdcall as an alias of
            // __fastcall. On x64 ELF the same name denotes System V.
            Convention::Stdcall | Convention::Fastcall if abi == Abi::X64Windows => {
                CallingConvention::MicrosoftX64
            }
            Convention::Stdcall => CallingConvention::Stdcall,
            Convention::Fastcall => CallingConvention::Fastcall,
            Convention::Thiscall => CallingConvention::Thiscall,
            Convention::Vectorcall => return Err("__vectorcall is unsupported".into()),
        };
        convention.model(abi)?;
        Ok(convention)
    }
}

impl FunctionSignature {
    pub fn from_definition(
        function: u64,
        types: &ProjectTypes,
        abi: Abi,
        id: TypeId,
    ) -> Result<Self, String> {
        let Some(Kind::FunctionDef(definition)) = types.store().get(id).map(|r| &r.kind) else {
            return Err("Choose a project function definition".into());
        };
        if definition.params.len() > MAX_PARAMETERS {
            return Err(format!(
                "Choose a prototype with at most {MAX_PARAMETERS} parameters"
            ));
        }
        let convention = CallingConvention::declared(definition.convention, abi)?;
        let mut parameters = Vec::with_capacity(definition.params.len());
        for (index, parameter) in definition.params.iter().enumerate() {
            let mut name = parameter.name.clone();
            if name.is_empty() {
                let mut ordinal = index + 1;
                loop {
                    name = format!("param_{ordinal}");
                    if !definition.params.iter().any(|p| p.name == name)
                        && !parameters
                            .iter()
                            .any(|p: &SignatureParameter| p.name == name)
                    {
                        break;
                    }
                    ordinal += 1;
                }
            }
            parameters.push(SignatureParameter {
                name,
                ty: convert(&parameter.ty, abi)?,
            });
        }
        let mut signature = Self {
            function,
            engine: SIGNATURE_FINGERPRINT.into(),
            abi: abi.language().into(),
            convention,
            arguments: if definition.varargs {
                super::ArgumentMode::Variadic
            } else {
                super::ArgumentMode::Standard
            },
            type_context: String::new(),
            return_type: convert(&definition.ret, abi)?,
            parameters,
        };
        signature.bind_types(types)?;
        signature.validate()?;
        Ok(signature)
    }
}

fn convert(mut ty: &Ty, abi: Abi) -> Result<SignatureType, String> {
    let mut pointer_depth = 0;
    let base = loop {
        match ty {
            Ty::Pointer { to, size } => {
                if size.is_some_and(|s| u32::from(s) != abi.organization().pointer_size())
                    || pointer_depth == MAX_POINTER_DEPTH
                {
                    return Err(format!(
                        "Use at most {MAX_POINTER_DEPTH} native-width pointer levels"
                    ));
                }
                pointer_depth += 1;
                ty = to;
            }
            Ty::Ref(TypeRef::Builtin(builtin)) => break SignatureBase::from_builtin(*builtin),
            Ty::Ref(TypeRef::User(id)) => break SignatureBase::Project(*id),
            Ty::Ref(TypeRef::Archive(_)) => {
                return Err("Resolve archive types in the project first".into());
            }
            Ty::Function(_) | Ty::Array { .. } => {
                return Err("Use a named type for an inline function or array".into());
            }
        }
    };
    Ok(SignatureType {
        base,
        pointer_depth,
    })
}
