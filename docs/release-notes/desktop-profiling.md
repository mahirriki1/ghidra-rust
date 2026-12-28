- Start loading a binary as soon as its worker is ready. The desktop can
  paint its first frame during the load and request the first graph sooner
  when the background cache information is ready.
- Profile the first visible instruction, pseudocode and active frames with
  the opt-in Linux x86-64 desktop profiler. It reports response handling,
  drawing and buffer swap times separately. Measuring when pixels reach a
  physical display requires additional tools.
