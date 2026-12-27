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
    session.request(Command::Terminate).unwrap();
    assert_eq!(wait(session).status, Status::Ended);
}
