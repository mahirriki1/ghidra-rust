use super::{Command, LiveSession, Status, wait};
use ghidra_rust::debugger::live::{Edit, Inspect};
pub fn check(session: &LiveSession) {
    let start = wait(session);
    let Status::Paused(r) = start.status else {
        panic!("{}", start.message)
    };
    let inspect = |action| {
        session.request(Command::Inspect(action)).unwrap();
        let state = wait(session);
        let v = state.view.unwrap_or_else(|| panic!("{}", state.message));
        assert!(v.warnings.is_empty(), "{:?}", v.warnings);
        v
    };
    let watch = inspect(Inspect::Watch("[RSP + 0x0]".into()));
    assert!(
        watch
            .tools
            .regions
            .iter()
            .any(|m| m.base <= r.rsp && r.rsp < m.end)
    );
    let word = watch.tools.watches[0].1.unwrap();
    let reg = Edit::Register("rax".into(), r.rax ^ 1);
    let before = inspect(Inspect::Preview(reg.clone()));
    assert_eq!(
        before.tools.preview.as_ref().unwrap().before,
        Edit::Register("rax".into(), r.rax)
    );
    assert!(inspect(Inspect::Cancel).tools.history.is_empty());
    inspect(Inspect::Preview(reg.clone()));
    let navigated = inspect(Inspect::Listing(r.rip));
    assert!(navigated.tools.preview.is_none());
    assert_eq!(navigated.listing_runtime.as_ref().unwrap().address, r.rip);
    inspect(Inspect::Watch("rax".into()));
    inspect(Inspect::Preview(reg));
    assert_eq!(inspect(Inspect::Apply).tools.watches[1].1, Some(r.rax ^ 1));
    inspect(Inspect::Preview(Edit::Register("rax".into(), r.rax)));
    inspect(Inspect::Apply);
    for val in [word ^ 1, word] {
        inspect(Inspect::Preview(Edit::Memory(r.rsp, vec![val as u8])));
        assert_eq!(inspect(Inspect::Apply).tools.watches[0].1, Some(val));
    }
    let done = inspect(Inspect::Unwatch(0));
    assert_eq!(done.tools.history.len(), 4);
    assert_eq!(done.tools.watches[0].1, Some(r.rax));
    let flags = done.registers.iter().find(|r| r.name == "eflags").unwrap();
    let flags = u64::from_str_radix(flags.value.strip_prefix("0x").unwrap(), 16).unwrap();
    for value in [flags ^ 1, flags] {
        inspect(Inspect::Preview(Edit::Register("eflags".into(), value)));
        let edited = inspect(Inspect::Apply);
        assert_eq!(
            edited.tools.history.back().unwrap().after,
            Edit::Register("eflags".into(), value)
        );
    }
    for forbidden in [
        Edit::Memory(r.rip, vec![0]),
        Edit::Register("rip".into(), 0),
        Edit::Register("eflags".into(), flags ^ 0x100),
    ] {
        session
            .request(Command::Inspect(Inspect::Preview(forbidden)))
            .unwrap();
        let rejected = wait(session).view.unwrap();
        assert!(rejected.tools.preview.is_none());
        assert!(!rejected.warnings.is_empty());
        assert_eq!(rejected.tools.history.len(), 6);
    }
    session.request(Command::Terminate).unwrap();
    assert_eq!(wait(session).status, Status::Ended);
}
