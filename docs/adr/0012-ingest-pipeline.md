# ADR 0012: Flow 2: uploaded documents are cleaned, screened and can be quarantined

Status: accepted (2026-12-17, Plan gap)

## Context

Anyone employed can add documents; a PDF can carry instructions in white, tiny or off-page text, a Markdown
file in comments, any file in zero-width or tag characters.

## Decision

- `POST /documents` (OPA rule `upload`: role per section, kinds pdf/docx/markdown, 20 MB). Sniff the real
  type (HTML/SVG/XML refused, macros refused).
- The file is read in a process of its own: 60 seconds, 1 GB of memory (Linux only), one file at a time, none of the
  app's settings (services/ingest/reader.py; 2026-12-24, B-129, B-130). A file's own word about its size proves nothing,
  and a limit inside the API's process could not stop a library that is busy unpacking.
- Cleaning drops hidden PDF text (colour vs background, size, position), hidden DOCX runs, comments and
  hidden HTML in Markdown, after NFKC (a file whose hidden text has no plain end is refused, ADR 0035); strips zero-width, bidi, tag and control characters. Counts are findings.
- At most 500,000 characters of text, about 200 pages: every check below reads all of it, and the upload page waits
  five minutes.
- PII masked, in the file's name too (tenant's own addresses kept; no scan, no document, ADR 0035), chunked (260 words, 40 overlap, at most 6,000 characters), each chunk scored for injection;
  above the tier's threshold (public_upload 0.5, internal 0.8) it is quarantined for a manager.
- Written by its own login `zta_ingest` (INSERT/DELETE only, RLS WITH CHECK); trust tier stored per chunk. The
  document and its chunks are one transaction: an upload that fails leaves nothing and can be repeated.
- A company may store 500 documents and 200 MB (ADR 0035).

## Why

Cleaning removes what a person cannot see; quarantine catches what is visible but instruction-like.

## Consequences

Reviewers see masked text (`<EMAIL_ADDRESS>`) in quarantine (break-it B-14). The uploader sees, per chunk,
the start of each searchable chunk after masking and, for a held chunk, only its score, threshold and the
signals that fired, never its text (Streamlit "Upload documents" page, 2026-12-17). The score is a heuristic:
plan mode and taint labels still stand behind it.

## Where

services/ingest/, seed/011_ingest.sql, seed/021_upload_again.sql, tests/attacks/test_ingest_poisoning.py
