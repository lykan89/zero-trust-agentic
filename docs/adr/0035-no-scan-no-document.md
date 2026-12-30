# ADR 0035: An upload that can't be checked is not stored, and every company has a limit

Status: accepted (2026-12-26). Tested in local containers, and uploads on AWS on 2026-12-29
([checkout](../aws-checkout.md)). Adds to [ADR 0012](0012-ingest-pipeline.md).

## Context

Three findings of [the outside audit](../security-audit-2026-12-24.md) were about uploads (16, 17 and 19). We tried each of
them (B-150 to B-154):

- When the scanner for personal data was off, missing or crashed, the text was stored as it was, with a finding that said
  so. Nobody has to read a finding, and the assistant found the text at once.
- Hidden HTML text in a Markdown file got past the cleaner in many forms, for example `<div style=display:none>` without
  quotes, or a hidden element that nothing closes.
- The API read a request of any length to its end before it looked at who sent it. The upload page took 200 MB from
  anybody who opened it. No company had a limit, and all of them share one disk of 1 GB.

## Decision

- **No scan, no document.** `mask_pii()` raises an error when it can't check a text, so no caller can go on with it. The
  upload is refused (503, rule `pii_scan`) and nothing is stored. A web page is dropped, as before.
- **Hidden text goes with its element, or the whole file is refused.** If the cleaner can't tell where hidden text ends, it
  refuses the file (422, rule `upload_hidden_text`) and names the element.
- **A style hides its text unless we know that it doesn't.** The cleaner has a list of styles that leave text readable, with
  the values they may have. An element with any other style goes with its text, and the uploader sees how many did.
- **Limits.** A request may have 256 KB, an upload 21 MB (a file 20 MB). It is stopped while it comes in. A company may
  store 500 documents and 200 MB (`upload_limits` in policy/data.json); OPA is asked before the file is read, and again
  inside the transaction that writes it, one upload of a company at a time (409, rule `upload_quota`).
- **The file's name is checked like its text**, because it becomes the title of every piece: personal data in it is
  masked, and a name that reads like an instruction to the assistant is replaced by "Untitled document". When a detector
  is down the name stays, as the text's parts do ([ADR 0030](0030-detection-model-for-uploads.md)), and the finding
  `title_unchecked` says so.

## Why

- **Refuse, not guess.** A wrong guess about where hidden text ends leaves it in the knowledge base, where the person who
  uploaded it can't see it and the assistant can. A refused file can be put right in a minute.
- **The Markdown library says what is HTML.** Whether `<div hidden>` is HTML or an example in a code block depends on all
  of Markdown's rules. Our own patterns got it wrong in both directions. Now each tag gets a mark, the library reads the
  file, and we look where the marks came out.
- **A real browser is the judge.** We made random files out of tags, comments, quotes, code and broken pieces, opened them in
  Chromium and compared what it showed with what the cleaner kept. That found leaks that we had not thought of (B-152).
  After the last fix, about 97,000 more files showed no hidden text that was kept. A later run found two more leaks in 45,000
  files (B-225). After that fix, 32,000 files with many more of the elements that end early showed none.
- **A list of what is harmless, not of what hides.** The first version listed the styles that hide text. The review of the
  pull request found a turned element (`rotateY(90deg)`), and Chromium then showed dozens more that the list didn't know, such
  as `filter:invert(1)` or `color:lab(100% 0 0)` (B-219). Such a list is never complete. The new one was compared with
  Chromium too: 450 random mixes of styles that it calls harmless all showed their text.
- **FastAPI's own limit** (`max_body_size`) instead of a middleware of ours. It counts the bytes as they arrive, so a request
  that doesn't say its length is stopped too.
- **The numbers** leave room for five full companies on the disk of 1 GB. They are in the policy data, so they can be changed
  without touching the code.

## Consequences

- Uploads need Presidio and `PII_SCAN=on`. Chat doesn't: its approval card still says when a text was not scanned.
- **Documents from before this change** may be stored unmasked. This finds them (as the tables' owner):

  ```sql
  SELECT d.tenant, d.space, d.title, d.doc_id FROM kb_documents d JOIN ingest_findings f USING (doc_id)
  WHERE d.status = 'indexed' AND f.created_at >= d.created_at
    AND f.rule IN ('pii_scan_unavailable', 'pii_scan_failed');
  ```

  Delete them, or upload the same file again: it is read again and masked instead of being "unchanged".
- **Other documents from before this change** keep their old title and text, with hidden text or personal data that the new
  checks would find, and the same file uploaded again is "unchanged". Delete such a document first, then upload it
  again (B-224). `created_at` in `kb_documents` says how old one is.
- The cleaner removes a little too much rather than too little: about 1 % of the visible pieces in the random files. Of
  about 1,200 real Markdown files, from this repository and from installed packages, it refused one, a change log that
  mentions `<object>` without backticks, and took no text away as hidden.
- Visible text goes too when its element has a style that isn't on the list, for example `position:absolute`, a fixed height or
  a dark background. The 6,500 Markdown files on our test machine have 20 different styles, and 14 of them are on it.
- A Markdown comment (a link definition with no address) goes even from a code block, where a reader would see it: it is the
  usual way to hide a line, and readers don't agree on where every code block begins.
- **What it doesn't find:** text hidden by a style sheet outside the file, inside a closed `<details>`, in a picture's
  alternative text, in a link's address or title, or in a footnote that nothing refers to. Nor many elements inside each
  other that each make the text a little smaller or paler. The later screening for instructions still reads all of these.
- The upload page keeps a file in its memory while it is sent, and anybody who can open the page can send some. The limit is
  21 MB for each instead of 200 MB; how many come at once is not limited.
- A deleted document gives its room back. Its row (without text) stays, for the record.

## Where

services/ingest/hidden_html.py, cleaning.py, screening.py, detect.py and pipeline.py, services/api/main.py,
policy/zta.rego (`upload_no_room`), .streamlit/config.toml, tests/attacks/test_safer_uploads.py
