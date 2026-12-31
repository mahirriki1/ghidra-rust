//! Canonical traversal from the entry. Successor roles determine order,
//! independent of absolute addresses, relocation values or block storage order.
//! With two successors of the same role there is no safe correspondence.
use super::*;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key(Vec<Block>);

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Block {
    instructions: Vec<Operation>,
    successors: Vec<(u8, u8, usize)>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Operation {
    mnemonic: String,
    operands: String,
    call: Option<(bool, bool)>,
}

// Keep register names and operand punctuation. Discard whole numeric
// literals only, never embedded digits such as the register number in x12.
fn form(operands: &str) -> Option<String> {
    if !operands.is_ascii() || operands.len() > 512 {
        return None;
    }
    let mut result = String::with_capacity(operands.len());
    let mut token = String::new();
    let mut separated = false;
    for c in operands.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_alphanumeric() || c == '_' {
            if separated {
                result.push(' ');
                separated = false;
            }
            token.push(c.to_ascii_lowercase());
            continue;
        }
        if !token.is_empty() {
            let number = token.bytes().all(|b| b.is_ascii_digit())
                || token.strip_prefix("0x").is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit())
                });
            if number {
                result.push('#');
            } else {
                result.push_str(&token);
            }
            token.clear();
            separated = true;
        }
        if !c.is_ascii_whitespace() {
            separated = false;
            result.push(c);
        }
    }
    Some(result)
}

pub(super) fn key(view: &FunctionView) -> Option<(Key, Vec<u64>)> {
    if view.blocks.is_empty() || !view.warnings.is_empty() {
        return None;
    }
    let mut blocks = BTreeMap::new();
    for block in &view.blocks {
        if block.instructions.first()?.address != block.address
            || blocks.insert(block.address, block).is_some()
        {
            return None;
        }
    }
    let mut calls = BTreeMap::new();
    for call in &view.calls {
        if calls
            .insert(
                call.address,
                (call.target.is_some(), call.no_return.is_some()),
            )
            .is_some()
        {
            return None;
        }
    }
    let mut flow = BTreeMap::<u64, BTreeMap<(u8, u8), u64>>::new();
    for edge in &view.edges {
        let kind = match edge.kind {
            EdgeKind::Branch => 0,
            EdgeKind::True => 1,
            EdgeKind::False => 2,
            EdgeKind::Unknown => return None,
        };
        let evidence = match edge.evidence {
            None => 0,
            Some(EdgeEvidence::EngineJumpTable) => 1,
            Some(EdgeEvidence::ExceptionLandingPad { .. }) => 2,
        };
        let target = edge.target?;
        if !blocks.contains_key(&edge.source)
            || !blocks.contains_key(&target)
            || flow
                .entry(edge.source)
                .or_default()
                .insert((kind, evidence), target)
                .is_some()
        {
            return None;
        }
    }
    let mut numbered = BTreeMap::from([(view.address, 0usize)]);
    let mut queue = VecDeque::from([view.address]);
    let mut instructions = BTreeSet::new();
    let mut mnemonics = BTreeSet::new();
    let mut order = Vec::new();
    let mut result = Vec::with_capacity(blocks.len());
    while let Some(pc) = queue.pop_front() {
        let block = blocks.get(&pc)?;
        let mut row = Block {
            instructions: Vec::with_capacity(block.instructions.len()),
            successors: Vec::new(),
        };
        for insn in &block.instructions {
            if insn.mnemonic.is_empty()
                || insn.mnemonic.len() > 64
                || !insn.mnemonic.is_ascii()
                || !instructions.insert(insn.address)
            {
                return None;
            }
            let mnemonic = insn.mnemonic.to_ascii_lowercase();
            mnemonics.insert(mnemonic.clone());
            order.push(insn.address);
            row.instructions.push(Operation {
                mnemonic,
                operands: form(&insn.operands)?,
                call: calls.remove(&insn.address),
            });
        }
        if let Some(edges) = flow.remove(&pc) {
            for ((kind, evidence), target) in edges {
                let next = numbered.len();
                let index = numbered.entry(target).or_insert_with(|| {
                    queue.push_back(target);
                    next
                });
                row.successors.push((kind, evidence, *index));
            }
        }
        result.push(row);
    }
    if !calls.is_empty()
        || !flow.is_empty()
        || result.len() != blocks.len()
        || order.len() < 4
        || mnemonics.len() < 3
        || (blocks.len() == 1 && view.calls.is_empty() && order.len() < 6)
    {
        return None;
    }
    Some((Key(result), order))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_complete_immediate_literals_disappear() {
        assert_eq!(form("R12, [X1+0xff0]"), form("r12,[x1+4096]"));
        assert_ne!(form("r12, [x1+0xff0]"), form("r13,[x1+4096]"));
        assert_ne!(form("x0, x12"), form("x0, 12"));
        assert_ne!(form("x0, x 12"), form("x0, x12"));
        assert_ne!(form("a b"), form("ab"));
        assert_eq!(form("word  ptr [x1]"), form("word ptr[x1]"));
        assert_ne!(form("eax, [0x1000]"), form("eax, 0x1000"));
        assert!(form(&"0".repeat(513)).is_none());
    }
}
