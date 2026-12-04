- Sessions and projects can store a pre comment beside each address's
  comment. Files that contain one use annotation version 4, which earlier
  releases refuse to open. A session that reaches version 4 stays version 4
  after its last pre comment is removed or undone, including when it is
  saved inside a project, so earlier releases still refuse it. Sessions
  that never needed version 4 keep their version and exact format. The
  project file version stays 6.
- View → Annotations lists, filters and searches pre comments, marked `↑`,
  and Listing hovers show them. Ctrl+F text search finds them as
  "Pre comment" results. Opening a pre comment from either place returns
  to the function whose pseudocode showed its address, even when that
  address has no Listing row.
- Listing hovers keep a comment's line breaks, and comment previews and
  comment search snippets no longer show invisible or text-reordering
  characters. A long hover scrolls within the window, so a pre comment
  after a long comment stays reachable through its scroll bar. Hover text
  is built only while the hover is open.
- Renaming a function or label and saving a Decode result now respect the
  10,000-address annotation limit, as comments already did. Previously
  they could add an address past it, and later saves failed until the
  edit was undone. Existing addresses stay editable at the limit.
- Headless `search_text` comment hits name `comment_kind` (`end_of_line` or
  `pre`), and `annotations` replies can include `pre_comment`. Every comment
  hit carries `comment_kind`, including hits from unchanged older
  projects. Clients that strictly validate replies against a pinned copy of
  the previous `headless-v1.schema.json` must update it; the current schema
  accepts replies with or without the field. Clients that ignore unknown
  fields need no change.
- Headless comment `snippet`s show invisible and text-reordering characters
  as spaces. `range` still indexes the original comment, which `annotations`
  returns unchanged.
- Pre comments can only be added by loading a file that has them; editing
  and pseudocode, Listing and Graph display come in a later change.
