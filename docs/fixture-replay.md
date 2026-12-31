# Developer-only arithmetic fixture replay

This example tests one original, deterministic x64 arithmetic routine.
It is separate from the desktop, disabled by default, and has no remote
debugger or network transport. Only run a build you trust on development
machines you own or have permission to use.

## Record and check locally

Build the example on a Windows x64 development host with MSVC, then run
it from the repository root. Choose unused local output names. The recorder
refuses to replace existing files.

```powershell
cargo build --locked --features fixture-replay --example fixture-replay
$tool = ".\target\debug\examples\fixture-replay.exe"
& $tool record first.grtrace
& $tool replay first.grtrace
& $tool rerun first.grtrace
```

`record` starts a second copy of that same example under the native
Windows debugger. The only child mode runs the compiled arithmetic
fixture. There is no target path, attach mode, user expression, or trace
instruction stream to execute. After two constant loads, the routine starts
with `eax = 7` and `ecx = 4`, adds the counter to the accumulator, decrements
and branches until zero, then adds 25. It returns 42. The recorder samples
each instruction boundary in that region and checks the child exit status.

`replay` computes the 13 transitions in a fixed Rust arithmetic model. It
checks the initial and resulting states against all 14 recorded stops using
the exact instruction bytes, relative PC, main-image location, step
continuity, thread, `rax` and `rcx`. The last observation is at `ret`.
The return, stack, loader, other registers, flags beyond the loop condition,
and OS interactions are outside the model. The tool rejects a missing step,
wrong branch, changed supported register, missing mapping, or extra stop.
It never fills in missing observations.

To inspect a single transition, select its stop number. The checker still
validates the entire recording. The result shows the fixed operation, the
registers before it, and the next modeled state when one exists. Stop 12
falls through the loop condition. Stop 3 revisits the same PC with a
nonzero counter and takes the branch. The displayed instructions come
from the fixed model, even if the trace's display text changes.

```powershell
& $tool replay first.grtrace --at 12
& $tool replay first.grtrace --at 3
```

`rerun` checks the recording, file size and SHA-256 against the local build
before launching the built-in fixture under the debugger. It then compares
the two validated runs, including the code location relative to the image
entry point. The process IDs and relocated load addresses can
differ. The example cannot restore an arbitrary process or rewind live state.

## Compare across authorized machines offline

Use the same trusted build on each authorized Windows x64 machine. Record
`first.grtrace` on the first machine and copy only that recording to the
second machine through your usual private offline workflow. On the second
machine, run the following command explicitly.

```powershell
& $tool rerun first.grtrace --save second.grtrace
```

The command checks the original, reruns the built-in routine locally
and writes a new file only after all states agree. It exports only
the second machine's trimmed observations. It never takes a launch path
from the incoming recording. Copy `second.grtrace` back offline and compare
on the first machine. Two independently recorded files from the same build
also work.

```powershell
& $tool compare first.grtrace second.grtrace
```

The example opens no listener or connection.
The offline `replay` and `compare` code uses the normal x64 Windows or
Linux trace reader. Only Windows x64 has the native fixture recorder and
`rerun` command. An independently rebuilt binary may have a different hash.
Do not relax that check to compare builds. A local second process exercises
the protocol on one machine and cannot establish operation on a second host.

The recorder removes stack frames, module paths and unrelated register
values before export. No memory ranges are sampled. The unencrypted trace
still contains timing, process and thread IDs, addresses, image identity,
instruction text and bytes, and the retained registers. Keep it private.
A matching trace is internally consistent with the arithmetic model. A
fabricated recording could satisfy the same checks. A trace never authorizes
running a binary named in its data.

The ordinary [debug timeline](tracing.md) remains a read-only record of
sampled pauses. Its general recordings are insufficient for arbitrary
instruction replay.
