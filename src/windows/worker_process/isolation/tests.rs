use super::*;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

const ORIGINAL: &[u8] = b"original fixture\n";

#[test]
fn appcontainer_access_gate() {
    let mut container = Container::new().unwrap();
    let directory = container.directory.path().to_owned();
    let unrelated = directory.join("private.txt");
    std::fs::write(&unrelated, ORIGINAL).unwrap();
    assert_eq!(std::fs::read(&unrelated).unwrap(), ORIGINAL);
    container
        .copy(
            &mut File::open(std::env::current_exe().unwrap()).unwrap(),
            "child.exe",
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            u64::MAX,
        )
        .unwrap();
    container
        .copy(
            &mut File::open(&unrelated).unwrap(),
            "allowed.txt",
            FILE_GENERIC_READ,
            ORIGINAL.len() as u64,
        )
        .unwrap();

    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = tcp.local_addr().unwrap();
    tcp.set_nonblocking(true).unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let datagram = udp.local_addr().unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let arguments = [
        "--ignored",
        "--exact",
        "windows::worker_process::isolation::tests::probe_child",
        "--nocapture",
        "--test-threads=1",
    ]
    .map(OsStr::new);
    // Same test child, same Job and pipes, no AppContainer. Only the original
    // test executable and generated fixture are used in the positive control.
    let mut control = WorkerProcess::spawn(&std::env::current_exe().unwrap(), arguments).unwrap();
    writeln!(
        control.stdin.take().unwrap(),
        "control {} {}",
        address.port(),
        datagram.port()
    )
    .unwrap();
    assert_eq!(
        control.wait_for_exit(15_000).unwrap().unwrap().code(),
        Some(72)
    );
    assert!(tcp.accept().unwrap().1.ip().is_loopback());
    let mut packet = [0];
    assert_eq!(udp.recv(&mut packet).unwrap(), 1);
    assert_eq!(&packet, b"C");

    for policy in [Policy::Restricted, Policy::StandardControl] {
        let mut child = container.launch(&arguments, policy).unwrap();
        writeln!(
            child.stdin.take().unwrap(),
            "{policy:?} {} {}",
            address.port(),
            datagram.port()
        )
        .unwrap();
        let status = child.wait_for_exit(15_000).unwrap().expect("stalled probe");
        let mut errors = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut errors)
            .unwrap();
        let mut output = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut output)
            .unwrap();
        eprintln!("{policy:?} probe {status}, {errors} {output}");
        assert_eq!(status.code(), Some(73));
        assert!(output.contains("permitted fixture verified"));
        assert_eq!(tcp.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert!(matches!(
            udp.recv(&mut packet).unwrap_err().kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        assert_eq!(std::fs::read(&unrelated).unwrap(), ORIGINAL);
        assert_eq!(
            std::fs::read(directory.join("allowed.txt")).unwrap(),
            ORIGINAL
        );
        assert!(!directory.join("new.txt").exists());
        drop(child);
    }
    container.profile.remove().unwrap();
    container.pins.clear();
    container.directory.close().unwrap();
}

#[test]
#[ignore = "child of appcontainer_access_gate"]
fn probe_child() {
    use std::io::IsTerminal;
    if io::stdin().is_terminal() {
        return;
    }
    let mut line = String::new();
    if io::stdin().read_line(&mut line).unwrap() == 0 {
        return;
    }
    let (mode, ports) = line.trim().split_once(' ').unwrap();
    let (tcp, udp) = ports.split_once(' ').unwrap();
    crate::limits::configure_worker().unwrap();
    if mode == "control" {
        network(tcp, udp, false);
        std::process::exit(72);
    }
    let policy = match mode {
        "Restricted" => Policy::Restricted,
        "StandardControl" => Policy::StandardControl,
        _ => panic!("unexpected mode"),
    };
    let root = std::env::current_exe().unwrap();
    let directory = root.parent().unwrap();
    // SAFETY: GetCurrentProcess returns a valid process pseudo-handle.
    Sid::derive(directory.file_name().unwrap())
        .unwrap()
        .verify(unsafe { GetCurrentProcess() }, policy)
        .unwrap();
    assert!(std::env::var_os("PATH").is_none());
    assert_eq!(
        std::fs::read(directory.join("allowed.txt")).unwrap(),
        ORIGINAL
    );
    println!("permitted fixture verified");
    let denied = |e: io::Error| assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    denied(File::open(directory.join("private.txt")).unwrap_err());
    for name in ["private.txt", "allowed.txt", "new.txt"] {
        denied(
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(directory.join(name))
                .unwrap_err(),
        );
    }
    assert!(
        std::process::Command::new(&root)
            .arg("--help")
            .output()
            .is_err()
    );
    network(tcp, udp, true);
    io::stdout().flush().unwrap();
    std::process::exit(73);
}

fn network(tcp: &str, udp: &str, isolated: bool) {
    use windows_sys::Win32::Networking::WinSock::{
        WSACleanup, WSADATA, WSASYSCALLFAILURE, WSAStartup,
    };
    let mut data = WSADATA::default();
    // SAFETY: storage for the negotiated Winsock 2.2 configuration.
    let result = unsafe { WSAStartup(0x0202, &mut data) };
    // std::net panics on startup failure. Distinguish this from a TCP
    // rejection and require the job-only control to complete both probes.
    if isolated && result == WSASYSCALLFAILURE {
        eprintln!("Winsock initialization failed ({result}), no sockets opened");
        return;
    }
    assert_eq!(result, 0);
    let tcp = TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, tcp.parse::<u16>().unwrap()).into(),
        Duration::from_secs(2),
    );
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|s| s.send_to(b"C", (Ipv4Addr::LOCALHOST, udp.parse::<u16>().unwrap())));
    // SAFETY: balances our successful WSAStartup. std::net has its own reference.
    unsafe { WSACleanup() };
    if isolated {
        eprintln!("TCP: {tcp:?} UDP: {udp:?}");
        assert!(matches!(
            tcp.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::TimedOut
        ));
        if let Err(error) = udp {
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    } else {
        tcp.unwrap();
        assert_eq!(udp.unwrap(), 1);
    }
}
