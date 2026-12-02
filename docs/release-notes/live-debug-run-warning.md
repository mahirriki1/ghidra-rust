- The **Run program** confirmation now warns that the program runs with your
  permissions, outside any sandbox, and that programs you don't trust belong
  in a disposable VM. Enter, including a held Enter while the prompt opens,
  still does not confirm it.
- The confirmation now fits narrow windows: it no longer extends past the
  window edges, and its warning wraps.
- The live debugger guide explains how running a program differs from
  opening and analyzing it, and describes a disposable-VM workflow: prepare
  the VM, cut off shared folders, clipboard, drive redirection and external
  networking, snapshot before running, then power off and revert. Until
  remote debugging ships, run the desktop inside the VM.
