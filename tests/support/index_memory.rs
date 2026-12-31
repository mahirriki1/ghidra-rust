//! Opt-in process-tree samples for the isolated, single-threaded index test.
//! Include the harness and every live descendant in each observed sum.
//! Working sets may double-count shared pages. Samples can miss short peaks.
use serde::Serialize;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

#[repr(C)]
#[derive(Default)]
struct Counters {
    cb: u32,
    faults: u32,
    peak_working_set: usize,
    working_set: usize,
    quota_and_pagefile: [usize; 6],
    private: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn K32GetProcessMemoryInfo(process: HANDLE, counters: *mut Counters, size: u32) -> i32;
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: created only from a valid, owned snapshot or process handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn descendants() -> Vec<u32> {
    // SAFETY: no pointer arguments. This snapshot is closed by Handle.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    assert_ne!(raw, INVALID_HANDLE_VALUE);
    let snapshot = Handle(raw);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut family = Vec::new();
    // SAFETY: the process snapshot stays open and the sized entry is writable.
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    assert_ne!(more, 0);
    while more != 0 {
        family.push((entry.th32ParentProcessID, entry.th32ProcessID));
        // SAFETY: same process snapshot and entry as the first call.
        more = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    let mut tree = vec![std::process::id()];
    let mut next = 0;
    while let Some(&pid) = tree.get(next) {
        for &(parent, child) in &family {
            if parent == pid && !tree.contains(&child) {
                tree.push(child);
            }
        }
        next += 1;
    }
    tree
}

fn sample(pid: u32) -> Option<(usize, usize)> {
    // SAFETY: a process can exit between enumeration and OpenProcess.
    // Request only the access rights needed for its memory counters.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let handle = Handle(raw);
    let len = size_of::<Counters>() as u32;
    let mut result = Counters {
        cb: len,
        ..Default::default()
    };
    // SAFETY: Counters matches PROCESS_MEMORY_COUNTERS_EX in psapi.h, including
    // its six SIZE_T quota/pagefile fields. The live output buffer has len bytes.
    let ok = unsafe { K32GetProcessMemoryInfo(handle.0, &mut result, len) };
    (ok != 0 && result.working_set > 0 && result.private > 0)
        .then_some((result.working_set, result.private))
}

#[derive(Default, Serialize)]
pub struct Peaks {
    samples: usize,
    incomplete: usize,
    with_workers: usize,
    process_count: usize,
    sum_working_set_bytes: usize,
    sum_private_bytes: usize,
    controller_private_bytes: usize,
    workers_private_bytes: usize,
}

impl Peaks {
    fn observe(&mut self) {
        let pids = descendants();
        let Some((mut working_set, controller)) = sample(pids[0]) else {
            self.incomplete += 1;
            return;
        };
        let mut workers = 0;
        for &child in &pids[1..] {
            let Some((working, private)) = sample(child) else {
                self.incomplete += 1;
                return;
            };
            workers += private;
            working_set += working;
        }
        self.samples += 1;
        self.with_workers += usize::from(pids.len() > 1);
        self.process_count = self.process_count.max(pids.len());
        self.sum_working_set_bytes = self.sum_working_set_bytes.max(working_set);
        self.sum_private_bytes = self.sum_private_bytes.max(controller + workers);
        self.controller_private_bytes = self.controller_private_bytes.max(controller);
        self.workers_private_bytes = self.workers_private_bytes.max(workers);
    }
}

pub struct Sampler {
    stop: mpsc::Sender<()>,
    handle: JoinHandle<Peaks>,
}

impl Sampler {
    pub fn start() -> Self {
        let (stop, receive) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut peaks = Peaks::default();
            loop {
                peaks.observe();
                if !matches!(
                    receive.recv_timeout(Duration::from_millis(20)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    break peaks;
                }
            }
        });
        Self { stop, handle }
    }

    pub fn stop(self) -> Peaks {
        self.stop.send(()).unwrap();
        let peaks = self.handle.join().unwrap();
        assert!(peaks.with_workers != 0, "no complete worker samples");
        peaks
    }
}
