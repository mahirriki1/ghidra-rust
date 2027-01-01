- Save a project and choose Analysis → Project index to process its known
  functions in the background. Cancel a running job and resume from
  completed batches, including after reopening the project.
- Open a saved index to load individual graphs and pseudocode on demand.
  Search disassembly and pseudocode, or page through incoming and outgoing
  calls, memory accesses and address formation. Results keep their saved
  provenance and partial coverage remains visible.
- Set per-program result memory, input size and project index disk budgets
  with environment variables. The image ceiling is 256 MiB. Large or
  complex functions can still hit worker limits.
- Save up to 1,024 manual signatures and 32,768 defined instructions within
  separate encoded size limits. Listing edits can refresh affected known
  functions across multiple worker batches.
- Repeated project saves can reuse unchanged records after verifying the
  previous checkpoint. A changed project on disk can stop a save. Each
  save still needs space for a full temporary file.
- Keep the optional index directory beside the project to reuse saved
  analysis. Older applications may reject projects above their original
  size or record limits.
