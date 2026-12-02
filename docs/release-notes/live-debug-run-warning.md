- The **Run program** confirmation now warns that the program runs with your
  permissions, outside any sandbox, and that programs you don't trust belong
  in a disposable VM. Enter, including a held Enter while the prompt opens,
  still does not confirm it.
- The confirmation now follows the window's current width each time it
  appears, so it fits narrow windows and its warning wraps.
- The live debugger guide explains how running a program differs from
  opening and analyzing it, and describes a disposable-VM workflow: prepare
  a Linux x86-64 VM, cut off shared folders, clipboard and drive
  redirection, remove its network or isolate it with no route to the host,
  snapshot before running, then power off and revert. Until remote
  debugging ships, run the desktop inside the VM.
