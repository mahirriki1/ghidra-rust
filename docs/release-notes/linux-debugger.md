- On Linux x86-64, choose **Debug** to launch a trusted local executable at
  its runtime entry or attach to a permitted PID. Configure arguments, working
  directory and environment independently of the open static image. Requires
  GDB at `/usr/bin/gdb`. Targets run outside the analysis sandbox.
- Pause, continue, step into or over instructions, and step out of a frame.
  Inspect RIP, RSP, RAX, signals, exit status and the last 32 KiB of launched
  program output. Terminate a launched process or detach from an attached one.
