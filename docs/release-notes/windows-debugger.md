- Launch a trusted local x64 executable or attach by PID on Windows from
  **Debug**. Continue, pause, step and inspect exceptions from the session
  toolbar. Stop terminates a launch and detaches from an existing process.
- Set software breakpoints from the live listing, inspect general registers
  and memory, switch threads and follow caller frames. The Windows panel
  also lists loaded modules and captures OutputDebugString messages.
- Follow verified PE stops through address randomization into the listing,
  graph and mapped pseudocode. Relaunch with main-image breakpoints.
  WOW64, ARM64 and interactive console I/O are unsupported. Targets run
  with the user's permissions.
