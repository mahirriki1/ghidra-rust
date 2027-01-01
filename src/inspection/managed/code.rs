//! Instruction boundaries and branch destinations for class Code arrays
//! (JVMS 6) and CLI method bodies (ECMA-335 III). No evaluation or linking.
use super::*;

// Each row starts at a multiple of 16. Empty slots are reserved encodings.
#[rustfmt::skip]
const JVM: [[&str;16];13] = [
    ["nop","aconst_null","iconst_m1","iconst_0","iconst_1","iconst_2","iconst_3","iconst_4","iconst_5","lconst_0","lconst_1","fconst_0","fconst_1","fconst_2","dconst_0","dconst_1"],
    ["bipush","sipush","ldc","ldc_w","ldc2_w","iload","lload","fload","dload","aload","iload_0","iload_1","iload_2","iload_3","lload_0","lload_1"],
    ["lload_2","lload_3","fload_0","fload_1","fload_2","fload_3","dload_0","dload_1","dload_2","dload_3","aload_0","aload_1","aload_2","aload_3","iaload","laload"],
    ["faload","daload","aaload","baload","caload","saload","istore","lstore","fstore","dstore","astore","istore_0","istore_1","istore_2","istore_3","lstore_0"],
    ["lstore_1","lstore_2","lstore_3","fstore_0","fstore_1","fstore_2","fstore_3","dstore_0","dstore_1","dstore_2","dstore_3","astore_0","astore_1","astore_2","astore_3","iastore"],
    ["lastore","fastore","dastore","aastore","bastore","castore","sastore","pop","pop2","dup","dup_x1","dup_x2","dup2","dup2_x1","dup2_x2","swap"],
    ["iadd","ladd","fadd","dadd","isub","lsub","fsub","dsub","imul","lmul","fmul","dmul","idiv","ldiv","fdiv","ddiv"],
    ["irem","lrem","frem","drem","ineg","lneg","fneg","dneg","ishl","lshl","ishr","lshr","iushr","lushr","iand","land"],
    ["ior","lor","ixor","lxor","iinc","i2l","i2f","i2d","l2i","l2f","l2d","f2i","f2l","f2d","d2i","d2l"],
    ["d2f","i2b","i2c","i2s","lcmp","fcmpl","fcmpg","dcmpl","dcmpg","ifeq","ifne","iflt","ifge","ifgt","ifle","if_icmpeq"],
    ["if_icmpne","if_icmplt","if_icmpge","if_icmpgt","if_icmple","if_acmpeq","if_acmpne","goto","jsr","ret","tableswitch","lookupswitch","ireturn","lreturn","freturn","dreturn"],
    ["areturn","return","getstatic","putstatic","getfield","putfield","invokevirtual","invokespecial","invokestatic","invokeinterface","invokedynamic","new","newarray","anewarray","arraylength","athrow"],
    ["checkcast","instanceof","monitorenter","monitorexit","","multianewarray","ifnull","ifnonnull","goto_w","jsr_w","","","","","",""],
];

#[rustfmt::skip]
const CIL: [[&str;16];17] = [
    ["nop","break","ldarg.0","ldarg.1","ldarg.2","ldarg.3","ldloc.0","ldloc.1","ldloc.2","ldloc.3","stloc.0","stloc.1","stloc.2","stloc.3","ldarg.s","ldarga.s"],
    ["starg.s","ldloc.s","ldloca.s","stloc.s","ldnull","ldc.i4.m1","ldc.i4.0","ldc.i4.1","ldc.i4.2","ldc.i4.3","ldc.i4.4","ldc.i4.5","ldc.i4.6","ldc.i4.7","ldc.i4.8","ldc.i4.s"],
    ["ldc.i4","ldc.i8","ldc.r4","ldc.r8","","dup","pop","jmp","call","calli","ret","br.s","brfalse.s","brtrue.s","beq.s","bge.s"],
    ["bgt.s","ble.s","blt.s","bne.un.s","bge.un.s","bgt.un.s","ble.un.s","blt.un.s","br","brfalse","brtrue","beq","bge","bgt","ble","blt"],
    ["bne.un","bge.un","bgt.un","ble.un","blt.un","switch","ldind.i1","ldind.u1","ldind.i2","ldind.u2","ldind.i4","ldind.u4","ldind.i8","ldind.i","ldind.r4","ldind.r8"],
    ["ldind.ref","stind.ref","stind.i1","stind.i2","stind.i4","stind.i8","stind.r4","stind.r8","add","sub","mul","div","div.un","rem","rem.un","and"],
    ["or","xor","shl","shr","shr.un","neg","not","conv.i1","conv.i2","conv.i4","conv.i8","conv.r4","conv.r8","conv.u4","conv.u8","callvirt"],
    ["cpobj","ldobj","ldstr","newobj","castclass","isinst","conv.r.un","","","unbox","throw","ldfld","ldflda","stfld","ldsfld","ldsflda"],
    ["stsfld","stobj","conv.ovf.i1.un","conv.ovf.i2.un","conv.ovf.i4.un","conv.ovf.i8.un","conv.ovf.u1.un","conv.ovf.u2.un","conv.ovf.u4.un","conv.ovf.u8.un","conv.ovf.i.un","conv.ovf.u.un","box","newarr","ldlen","ldelema"],
    ["ldelem.i1","ldelem.u1","ldelem.i2","ldelem.u2","ldelem.i4","ldelem.u4","ldelem.i8","ldelem.i","ldelem.r4","ldelem.r8","ldelem.ref","stelem.i","stelem.i1","stelem.i2","stelem.i4","stelem.i8"],
    ["stelem.r4","stelem.r8","stelem.ref","ldelem","stelem","unbox.any","","","","","","","","","",""],
    ["","","","conv.ovf.i1","conv.ovf.u1","conv.ovf.i2","conv.ovf.u2","conv.ovf.i4","conv.ovf.u4","conv.ovf.i8","conv.ovf.u8","","","","",""],
    ["","","refanyval","ckfinite","","","mkrefany","","","","","","","","",""],
    ["ldtoken","conv.u2","conv.u1","conv.i","conv.ovf.i","conv.ovf.u","add.ovf","add.ovf.un","mul.ovf","mul.ovf.un","sub.ovf","sub.ovf.un","endfinally","leave","leave.s","stind.i"],
    ["conv.u","","","","","","","","","","","","","","",""],
    // Two-byte opcodes prefixed by FE.
    ["arglist","ceq","cgt","cgt.un","clt","clt.un","ldftn","ldvirtftn","","ldarg","ldarga","starg","ldloc","ldloca","stloc","localloc"],
    ["","endfilter","unaligned.","volatile.","tail.","initobj","constrained.","cpblk","initblk","no.","rethrow","","sizeof","refanytype","readonly.",""],
];

fn name(runtime: Runtime, op: u16) -> Option<&'static str> {
    let (table, index): (&[[_; 16]], _) = match (runtime, op) {
        (Runtime::Jvm, 0..=0xc9) => (&JVM, op),
        (Runtime::Jvm, 0xc415..=0xc419 | 0xc436..=0xc43a | 0xc484 | 0xc4a9) => (&JVM, op & 255),
        (Runtime::Dotnet, 0..=0xe0) => (&CIL, op),
        (Runtime::Dotnet, 0xfe00..=0xfe1e) => (&CIL, 0xf0 + (op & 255)),
        _ => return None,
    };
    let name = table[usize::from(index / 16)][usize::from(index % 16)];
    (!name.is_empty()).then_some(name)
}

enum Form {
    Fixed(u32),
    Branch(u32),
    Switch,
}

fn form(runtime: Runtime, op: u16) -> Form {
    use Form::*;
    match runtime {
        Runtime::Jvm => match op {
            0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => Fixed(1),
            0x11 | 0x13 | 0x14 | 0x84 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => Fixed(2),
            0x99..=0xa8 | 0xc6 | 0xc7 => Branch(2),
            0xc8 | 0xc9 => Branch(4),
            0xaa | 0xab => Switch,
            0xc5 => Fixed(3),
            0xb9 | 0xba | 0xc484 => Fixed(4),
            0xc400..=0xc4ff => Fixed(2),
            _ => Fixed(0),
        },
        Runtime::Dotnet => match op {
            0x0e..=0x13 | 0x1f | 0xfe12 | 0xfe19 => Fixed(1),
            0xfe09..=0xfe0e => Fixed(2),
            0x21 | 0x23 => Fixed(8),
            0x20
            | 0x22
            | 0x27..=0x29
            | 0x6f..=0x75
            | 0x79
            | 0x7b..=0x81
            | 0x8c
            | 0x8d
            | 0x8f
            | 0xa3..=0xa5
            | 0xc2
            | 0xc6
            | 0xd0
            | 0xfe06
            | 0xfe07
            | 0xfe15
            | 0xfe16
            | 0xfe1c => Fixed(4),
            0x2b..=0x37 | 0xde => Branch(1),
            0x38..=0x44 | 0xdd => Branch(4),
            0x45 => Switch,
            _ => Fixed(0),
        },
    }
}

fn padding(offset: u32) -> u32 {
    3 - offset % 4
}

/// A CLI prefix is displayed at its own byte offset. A control transfer or
/// exception boundary can only address the beginning of the whole sequence.
pub(super) fn prefix(op: &Operation) -> bool {
    matches!(op.opcode, 0xfe12..=0xfe14 | 0xfe16 | 0xfe19 | 0xfe1e)
}

fn valid_operand(runtime: Runtime, op: &Operation, width: u32) -> bool {
    let Some(v) = op.operand else {
        return width == 0 && op.reference.is_empty();
    };
    let symbol = !op.reference.is_empty();
    match (runtime, op.opcode) {
        (Runtime::Jvm, 0xb2..=0xbb | 0xbd | 0xc0 | 0xc1 | 0xc5) => {
            return symbol
                && (1..=65535).contains(&v)
                && op.extra.is_none_or(|count| (1..=255).contains(&count));
        }
        (Runtime::Jvm, 0x12..=0x14) => {
            return v > 0
                && (op.opcode != 0x14 || !symbol)
                && v <= if width == 1 { 255 } else { 65535 };
        }
        (Runtime::Dotnet, 0x27 | 0x28 | 0x6f | 0x73 | 0xfe06 | 0xfe07) => {
            return symbol && matches!(v >> 24, 6 | 10 | 43) && v & 0xff_ffff != 0;
        }
        (Runtime::Dotnet, 0x7b..=0x80) => {
            return symbol && matches!(v >> 24, 4 | 10) && v & 0xff_ffff != 0;
        }
        _ if symbol => return false,
        _ => {}
    }
    match (runtime, op.opcode, width) {
        (Runtime::Jvm, 0x10, _) | (Runtime::Dotnet, 0x1f, _) => i8::try_from(v).is_ok(),
        (Runtime::Jvm, 0x11, _) => i16::try_from(v).is_ok(),
        (Runtime::Jvm, 0x84, _) => {
            u8::try_from(v).is_ok() && op.extra.is_some_and(|n| i8::try_from(n).is_ok())
        }
        (Runtime::Jvm, 0xc484, _) => {
            u16::try_from(v).is_ok() && op.extra.is_some_and(|n| i16::try_from(n).is_ok())
        }
        (Runtime::Jvm, 0xbc, _) => (4..=11).contains(&v),
        (Runtime::Dotnet, 0x20, _) => i32::try_from(v).is_ok(),
        (Runtime::Dotnet, 0xfe12, _) => matches!(v, 1 | 2 | 4),
        (Runtime::Dotnet, 0xfe19, _) => (1..=7).contains(&v),
        (_, _, 1) => u8::try_from(v).is_ok(),
        (_, _, 2) => u16::try_from(v).is_ok(),
        (_, _, 4) => u32::try_from(v).is_ok(),
        (_, _, 8) => true,
        _ => false,
    }
}

pub(super) fn valid(runtime: Runtime, op: &Operation) -> bool {
    let opcode = op.opcode;
    if name(runtime, opcode) != Some(op.mnemonic.as_str()) || op.keys.len() > MAX_TARGETS {
        return false;
    }
    let prefix = if opcode > 255 { 2 } else { 1 };
    let extra = runtime == Runtime::Jvm && matches!(opcode, 0x84 | 0xc484 | 0xb9 | 0xc5);
    if extra != op.extra.is_some() {
        return false;
    }
    let n = op.keys.len() as u32;
    match form(runtime, opcode) {
        Form::Fixed(width) => {
            op.length == prefix + width
                && valid_operand(runtime, op, width)
                && op.targets.is_empty()
                && op.keys.is_empty()
        }
        Form::Branch(width) => {
            op.length == prefix + width
                && op.targets.len() == 1
                && op.keys.is_empty()
                && op.operand.is_none()
                && op.reference.is_empty()
        }
        Form::Switch => {
            if op.operand.is_some() || !op.reference.is_empty() {
                return false;
            }
            match runtime {
                Runtime::Dotnet => {
                    op.targets.len() == op.keys.len()
                        && op.length == 5 + 4 * n
                        && op.keys.iter().copied().eq(0..n as i32)
                }
                Runtime::Jvm => {
                    op.targets.len() == op.keys.len() + 1
                        && if opcode == 0xaa {
                            n != 0
                                && op.length == 13 + padding(op.offset) + 4 * n
                                && op
                                    .keys
                                    .windows(2)
                                    .all(|p| p[0].checked_add(1) == Some(p[1]))
                        } else {
                            op.length == 9 + padding(op.offset) + 8 * n
                                && op.keys.windows(2).all(|p| p[0] < p[1])
                        }
                }
            }
        }
    }
}

fn target(base: u32, delta: i32) -> Result<u32> {
    base.checked_add_signed(delta)
        .ok_or_else(|| "Bytecode branch target overflow".into())
}

fn switch(reader: &mut Reader<'_>, op: &mut Operation, remaining: usize) -> Result<()> {
    if op.opcode == 0x45 {
        let n = reader.le32()? as usize;
        if n > remaining || n > reader.left() / 4 {
            return Err("Invalid CIL switch length".into());
        }
        let base = (reader.at + 4 * n) as u32;
        for key in 0..n {
            op.keys.push(key as i32);
            op.targets.push(target(base, reader.le32()? as i32)?);
        }
        return Ok(());
    }
    if reader
        .take(padding(op.offset) as usize)?
        .iter()
        .any(|&b| b != 0)
    {
        return Err("Invalid JVM switch padding".into());
    }
    op.targets.push(target(op.offset, reader.be32()? as i32)?);
    if op.opcode == 0xaa {
        let low = reader.be32()? as i32;
        let high = reader.be32()? as i32;
        let count = i64::from(high) - i64::from(low) + 1;
        if count <= 0 || count >= remaining as i64 || count > (reader.left() / 4) as i64 {
            return Err("Invalid JVM tableswitch bounds".into());
        }
        for key in low..=high {
            op.keys.push(key);
            op.targets.push(target(op.offset, reader.be32()? as i32)?);
        }
    } else {
        let count = reader.be32()? as usize;
        if count >= remaining || count > reader.left() / 8 {
            return Err("Invalid JVM lookupswitch count".into());
        }
        for _ in 0..count {
            op.keys.push(reader.be32()? as i32);
            op.targets.push(target(op.offset, reader.be32()? as i32)?);
        }
    }
    Ok(())
}

fn operand(
    reader: &mut Reader<'_>,
    runtime: Runtime,
    op: &mut Operation,
    width: u32,
) -> Result<()> {
    let value = match (runtime, op.opcode, width) {
        (_, _, 0) => return Ok(()),
        (Runtime::Jvm, 0x10, _) | (Runtime::Dotnet, 0x1f, _) => i64::from(reader.byte()? as i8),
        (_, _, 1) => i64::from(reader.byte()?),
        (Runtime::Jvm, 0x11, _) => i64::from(reader.be16()? as i16),
        (Runtime::Jvm, 0x84, _) => {
            let slot = reader.byte()?;
            op.extra = Some(i32::from(reader.byte()? as i8));
            i64::from(slot)
        }
        (Runtime::Jvm, 0xc484, _) => {
            let slot = reader.be16()?;
            op.extra = Some(i32::from(reader.be16()? as i16));
            i64::from(slot)
        }
        (Runtime::Jvm, 0xb9 | 0xba | 0xc5, _) => {
            let index = reader.be16()?;
            if op.opcode != 0xba {
                let count = reader.byte()?;
                if count == 0 {
                    return Err("Invalid JVM argument or dimension count".into());
                }
                op.extra = Some(i32::from(count));
            } else if reader.byte()? != 0 {
                return Err("Invalid invokedynamic padding".into());
            }
            if op.opcode != 0xc5 && reader.byte()? != 0 {
                return Err("Invalid invoke padding".into());
            }
            i64::from(index)
        }
        (Runtime::Jvm, _, 2) => i64::from(reader.be16()?),
        (Runtime::Dotnet, _, 2) => i64::from(reader.le16()?),
        (Runtime::Dotnet, 0x20, _) => i64::from(reader.le32()? as i32),
        (Runtime::Dotnet, _, 4) => i64::from(reader.le32()?),
        (Runtime::Dotnet, _, 8) => reader.le64()? as i64,
        _ => return Err("Unsupported bytecode operand".into()),
    };
    op.operand = Some(value);
    Ok(())
}

pub(super) fn decode(
    bytes: &[u8],
    runtime: Runtime,
    budget: &mut Budget,
    mut resolve: impl FnMut(&mut Operation) -> Result<()>,
) -> Result<Vec<Operation>> {
    budget.body(bytes.len())?;
    let mut reader = Reader::new(bytes);
    let mut result = Vec::new();
    while reader.left() != 0 {
        let offset = reader.at as u32;
        let mut opcode = u16::from(reader.byte()?);
        if matches!(
            (runtime, opcode),
            (Runtime::Jvm, 0xc4) | (Runtime::Dotnet, 0xfe)
        ) {
            opcode = (opcode << 8) | u16::from(reader.byte()?);
        }
        let mnemonic = name(runtime, opcode)
            .ok_or_else(|| format!("Unsupported bytecode opcode {opcode:#x} at {offset:#x}"))?;
        let mut op = Operation {
            offset,
            length: 0,
            opcode,
            mnemonic: mnemonic.into(),
            operand: None,
            extra: None,
            reference: String::new(),
            targets: Vec::new(),
            keys: Vec::new(),
        };
        match form(runtime, opcode) {
            Form::Fixed(width) => operand(&mut reader, runtime, &mut op, width)?,
            Form::Branch(width) => {
                let delta = match (runtime, width) {
                    (_, 1) => i32::from(reader.byte()? as i8),
                    (_, 2) => i32::from(reader.be16()? as i16),
                    (Runtime::Jvm, _) => reader.be32()? as i32,
                    (Runtime::Dotnet, _) => reader.le32()? as i32,
                };
                let base = if runtime == Runtime::Jvm {
                    offset
                } else {
                    reader.at as u32
                };
                op.targets.push(target(base, delta)?);
            }
            Form::Switch => switch(&mut reader, &mut op, MAX_TARGETS - budget.targets)?,
        }
        op.length = reader.at as u32 - offset;
        resolve(&mut op)?;
        budget.operation(&op)?;
        result.push(op);
    }
    Ok(result)
}
