"""The ingest pipeline (Flow 2): an uploaded file in, clean chunks in the knowledge base out.

    POST /documents (file, space). A refusal or a crash on the way leaves nothing behind: steps 3 and 8 are one
    transaction, so the same file can simply be uploaded again.
      1. OPA: may this role upload this kind and size to this section, and has its company room for it? The section
         decides the trust tier. Asked again in step 8, where uploads of one company wait for each other.
      2. detect.py: the bytes must be a PDF, DOCX or UTF-8 Markdown and agree with the file name.
      3. the raw file is kept under UPLOAD_DIR/raw/<tenant>/<doc_id>, never under its own name (once step 8 worked).
      4. cleaning.py: hidden text, tiny text, off-page text, HTML comments and hidden elements, zero-width,
         bidi and tag characters are removed; NFKC normalisation. Each removal is counted (ingest_findings).
         It runs in a process of its own with a time limit and a memory limit (reader.py).
         More than MAX_TEXT characters are refused: the checks below read every one of them. So is a file where it
         is unclear where its hidden text ends.
      5. screening.py: PII of the masked types becomes <TYPE> before anything is embedded, in the title too. A file
         that can't be checked is refused (ADR 0035).
      6. chunking.py: about 260-word chunks, 40 words of overlap, id = uuid5(tenant, doc_id, ordinal).
      7. screening.py: each chunk's instruction score; at or above the tier's threshold it goes to
         ingest_quarantine for a manager to review instead of the knowledge base. Chunks that a detector could
         not check are counted like the removals.
      8. the rest are embedded and written as rows of kb_articles, with doc_id, trust_tier and source_sha256,
         by the ingest writer login (zta_ingest: insert and delete chunks only; with Vault its own identity and
         a one-hour login). Postgres refuses a row for any tenant but the one the token service signed for (seed/023).
      9. one audit row, document.ingested, with the file's SHA-256 and the counts (never the text).

Not here, because they are cloud services (CHECKLIST, "Finish: cloud"): S3 with KMS for the raw file,
GuardDuty malware scanning, the Databricks job.

The doc id is uuid5(tenant, space, sha256): uploading the same file to the same section again finds the
existing document instead of adding a copy. reingest() runs steps 4-9 again from the stored file and replaces
the chunks exactly (stable chunk ids).
"""
from __future__ import annotations

import hashlib
import re
import uuid
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

import logfire
import psycopg

from services import audit, config, db, log_privacy, policy
from services.auth.tickets import ExchangeRefused
from services.kb import embeddings
from services.token_service import client as token_service

from . import chunking, cleaning, detect, detector, reader, screening

# About 200 pages, or 360 chunks: three to four minutes with the detection model. The upload page waits for five.
MAX_TEXT = 500_000
NAMESPACE = uuid.UUID("0b8f3c1e-55a4-4e0e-a7a4-9b3f2d1c6e21")


class IngestRefused(Exception):
    """Refused before anything was stored. rule: a stable id; the message is safe to show the uploader."""

    def __init__(self, rule: str, message: str, status: int = 400):
        super().__init__(message)
        self.rule, self.status = rule, status


@dataclass
class Result:
    doc_id: str
    title: str
    space: str
    trust_tier: str
    status: str            # indexed | unchanged
    chunks: int
    quarantined: int
    findings: dict
    # Per chunk, for the uploader (the upload page). accepted: ordinal, words and the start of the
    # chunk AFTER PII masking (what is now searchable). held: ordinal, score and the signals that fired, never
    # the text: a quarantined chunk is read only by a manager reviewing it.
    accepted: list = field(default_factory=list)
    held: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {**self.__dict__, "accepted": list(self.accepted), "held": list(self.held)}


def _raw_path(tenant: str, doc_id: str) -> Path:
    return Path(config.UPLOAD_DIR) / "raw" / tenant / doc_id


@contextmanager
def _writer(ctx) -> Iterator[psycopg.Connection]:
    """One transaction of the upload login, for ctx's company only. That login can't choose the company: it needs the
    token service's signed note (seed/023, 025), and that one wants ctx's run ticket."""
    try:
        proof = token_service.upload_note(ctx)
    except ExchangeRefused as exc:
        status = 503 if exc.error == "temporarily_unavailable" else 401
        raise IngestRefused("not_signed_in" if status == 401 else "token_service", exc.description, status) from exc
    with db.scoped_connection(db.Proven(ctx.tenant, ctx.role, ctx.user, proof), "ingest") as conn:
        yield conn


def _readers(ctx, space: str) -> list[str]:
    rows = db.scoped_rows(ctx, "SELECT role FROM kb_space_access WHERE space = %s ORDER BY role", (space,))
    return [r[0] for r in rows]


def _stored(run, ctx, doc_id: str) -> dict[str, int]:
    """What ctx's company stores already, without this document. run: how to ask, as (query, values) -> rows."""
    [(documents, size)] = run("SELECT count(*), coalesce(sum(size_bytes), 0) FROM kb_documents "
                              "WHERE tenant = %s AND status = 'indexed' AND doc_id <> %s", (ctx.tenant, doc_id))
    return {"stored_documents": int(documents), "stored_bytes": int(size)}


STATUS = {"upload_size": 413, "upload_quota": 409, "policy_unavailable": 503}   # of OPA's refusals; the rest: 403


def _allowed(ctx, space: str, kind: str, size: int, stored: dict[str, int]) -> policy.UploadDecision:
    decision = policy.upload(role=ctx.role, space=space, kind=kind, size=size, **stored)
    if decision.verdict != "allow":
        raise IngestRefused(decision.rule, decision.reason, STATUS.get(decision.rule, 403))
    return decision


def ingest(ctx, filename: str, data: bytes, space: str) -> Result:
    """Runs the whole pipeline for one upload by ctx (a SecurityContext). Raises IngestRefused."""
    with logfire.span("ingest {space}", space=_section(space), tenant=ctx.tenant, user=ctx.user, size=len(data)) as span:
        try:
            kind = detect.check(filename, data)
        except detect.Refused as exc:
            _rejected(ctx, space, exc.rule, len(data))
            raise IngestRefused(exc.rule, str(exc), 415 if exc.rule != "upload_size" else 413) from exc
        sha256 = hashlib.sha256(data).hexdigest()
        doc_id = str(uuid.uuid5(NAMESPACE, f"{ctx.tenant}:{space}:{sha256}"))
        try:
            decision = _allowed(ctx, space, kind, len(data), _stored(partial(db.scoped_rows, ctx), ctx, doc_id))
            # One that was stored without the scan for personal data, as was possible once, is read again.
            existing = db.scoped_rows(ctx, "SELECT title, trust_tier, chunks, quarantined FROM kb_documents d "
                                           "WHERE doc_id = %s AND status = 'indexed' AND NOT EXISTS "
                                           "(SELECT 1 FROM ingest_findings f WHERE f.doc_id = d.doc_id "
                                           "AND f.created_at >= d.created_at "
                                           "AND f.rule IN ('pii_scan_unavailable', 'pii_scan_failed'))", (doc_id,))
            if existing:
                span.set_attribute("status", "unchanged")
                title, tier, chunks, quarantined = existing[0]
                return Result(doc_id, title, space, tier, "unchanged", chunks, quarantined, {})
            result = _process(ctx, Upload(doc_id, detect.title_from(filename), space, kind, data, sha256,
                                          decision.trust_tier, decision.quarantine_threshold, new=True))
        except IngestRefused as exc:
            _rejected(ctx, space, exc.rule, len(data))
            raise
        span.set_attribute("doc_id", doc_id)
        span.set_attribute("chunks", result.chunks)
        span.set_attribute("quarantined", result.quarantined)
        return result


def reingest(ctx, doc_id: str) -> Result:
    """Runs cleaning to writing again from the stored file (new cleaning rules, a new embedding model)."""
    row = db.scoped_rows(ctx, "SELECT title, space, kind, sha256, trust_tier FROM kb_documents "
                              "WHERE doc_id = %s AND status = 'indexed'", (doc_id,))
    if not row:
        raise IngestRefused("not_found", "No such document.", 404)
    title, space, kind, sha256, tier = row[0]
    data = _raw_path(ctx.tenant, doc_id).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise IngestRefused("raw_changed", "The stored file no longer matches its SHA-256.", 409)
    decision = _allowed(ctx, space, kind, len(data), _stored(partial(db.scoped_rows, ctx), ctx, str(doc_id)))
    return _process(ctx, Upload(str(doc_id), title, space, kind, data, sha256, tier, decision.quarantine_threshold))


@dataclass(frozen=True)
class Upload:
    """What the pipeline knows about a file before it is read."""
    doc_id: str
    title: str
    space: str
    kind: str
    data: bytes
    sha256: str
    trust_tier: str
    threshold: float       # an instruction score from here on keeps a chunk out
    new: bool = False      # False: read again from the stored file


def _read(upload: Upload) -> cleaning.Cleaned:
    """Step 4, or why the file can't be read."""
    try:
        return reader.read(upload.kind, upload.data, MAX_TEXT)
    except cleaning.TooLong as exc:
        raise IngestRefused("upload_length", f"The text is longer than {MAX_TEXT:,} characters (about 200 pages). "
                                             "Upload it in parts.", 413) from exc
    except cleaning.HiddenTextRefused as exc:
        element = "an HTML comment" if str(exc) in ("", "comment") else f"an HTML element (<{exc}>)"
        raise IngestRefused("upload_hidden_text", f"The file hides text with {element}, and it is unclear where the "
                            "hidden text ends. Remove it, or close it. If it is an example, put it in backticks.",
                            422) from exc
    except reader.ReadRefused as exc:
        logfire.warn("upload not read: {rule} ({error})", rule=exc.rule, error=exc.log or exc.rule,
                     size=len(upload.data))
        raise IngestRefused(exc.rule, str(exc), exc.status) from exc


def _mask(ctx, title: str, text: str, findings: Counter) -> tuple[str, str]:
    """Step 5: the title and the text without personal data."""
    try:
        text = screening.mask_pii(text, ctx.tenant, findings)
        title = screening.mask_pii(title, ctx.tenant, findings)[:200]
    except screening.ScanUnavailable as exc:
        logfire.error("upload refused, no scan for personal data: {error}", error=log_privacy.safe_error(exc))
        raise IngestRefused("pii_scan", "The file can't be checked for personal data just now, so it isn't stored. "
                                        "Try again later, or tell your administrator.", 503) from exc
    return re.sub(r"<[^<>]*\Z", "", title), text   # half of a "<US_BANK_NUMBER>" at the cut (B-228)


Scored = list[tuple[chunking.Chunk, screening.Screened]]


def _screen(ctx, title: str, chunks: list[chunking.Chunk], threshold: float,
            findings: Counter) -> tuple[str, Scored, Scored]:
    """Step 7: (the title, the chunks to index, the chunks to hold for review)."""
    keep, held = [], []
    try:
        screened = screening.score(title)
        if any(r.endswith("_unavailable") for r in screened.reasons):   # it stays, as the parts below do (ADR 0030)
            findings["title_unchecked"] += 1
        if screened.score >= threshold:   # the assistant reads it with every chunk
            findings["title_replaced"] += 1
            title = "Untitled document"
        for chunk in chunks:
            screened = screening.score(chunk.text)
            findings.update(r for r in screened.reasons if r.endswith("_unavailable"))
            (held if screened.score >= threshold else keep).append((chunk, screened))
    except detector.DetectorRefused as exc:
        audit.record(ctx, "integrity.model_refused", {"model": config.INJECTION_MODEL_NAME}, required=False)
        raise IngestRefused("injection_model_refused", str(exc), 503) from exc
    return title, keep, held


def _add_document(conn, ctx, upload: Upload, title: str) -> None:
    """The document's own row, after a second look at the company's room for it: uploads of one company wait for each
    other here."""
    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"upload:{ctx.tenant}",))
    _allowed(ctx, upload.space, upload.kind, len(upload.data),
             _stored(lambda query, values: conn.execute(query, values).fetchall(), ctx, upload.doc_id))
    # Deleted before: then it belongs to whoever uploads it now.
    conn.execute("INSERT INTO kb_documents (doc_id, tenant, space, uploader, title, kind, size_bytes, sha256, "
                 "trust_tier, status) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'indexed') "
                 "ON CONFLICT (doc_id) DO UPDATE SET status = 'indexed', deleted_at = NULL, deleted_by = NULL, "
                 "uploader = CASE kb_documents.status WHEN 'deleted' THEN EXCLUDED.uploader "
                 "ELSE kb_documents.uploader END, title = EXCLUDED.title, trust_tier = EXCLUDED.trust_tier, "
                 "created_at = clock_timestamp()",
                 (upload.doc_id, ctx.tenant, upload.space, ctx.user, title, upload.kind, len(upload.data),
                  upload.sha256, upload.trust_tier))


def _index_chunk(conn, ctx, chunk_id: str, *, space: str, title: str, text: str, readers: list[str], doc_id: str,
                 ordinal: int, trust_tier: str, sha256: str, vector: list[float]) -> None:
    """One chunk as a row of the knowledge base."""
    conn.execute("INSERT INTO kb_articles (id, tenant, space, title, body, visible_to, doc_id, chunk_ordinal, "
                 "trust_tier, source_sha256, ingested_at, embedding, embedding_model) "
                 "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now(), %s::vector, %s)",
                 (chunk_id, ctx.tenant, space, title, text, readers, doc_id, ordinal, trust_tier, sha256,
                  embeddings.to_pgvector(vector), embeddings.model_id()))


def _store(ctx, upload: Upload, title: str, keep: Scored, held: Scored, findings: Counter) -> None:
    """Step 8, in one transaction. The document's older chunks go first."""
    vectors = embeddings.embed_documents([f"{title}\n{chunk.text}" for chunk, _ in keep])
    readers = _readers(ctx, upload.space)
    doc_id, total = upload.doc_id, len(keep) + len(held)
    with _writer(ctx) as conn:
        if upload.new:
            _add_document(conn, ctx, upload, title)
        conn.execute("DELETE FROM kb_articles WHERE tenant = %s AND doc_id = %s", (ctx.tenant, doc_id))
        conn.execute("UPDATE ingest_quarantine SET status = 'discarded', reviewed_by = 'reingest', "
                     "reviewed_at = now() WHERE doc_id = %s AND status = 'held'", (doc_id,))
        for (chunk, _), vector in zip(keep, vectors, strict=True):
            _index_chunk(conn, ctx, chunk.chunk_id, space=upload.space, text=chunk.text, readers=readers,
                         title=f"{title} (part {chunk.ordinal + 1} of {total})", doc_id=doc_id, ordinal=chunk.ordinal,
                         trust_tier=upload.trust_tier, sha256=upload.sha256, vector=vector)
        for chunk, screened in held:
            conn.execute("INSERT INTO ingest_quarantine (tenant, doc_id, chunk_id, ordinal, text, text_sha256, score, "
                         "reasons) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                         (ctx.tenant, doc_id, chunk.chunk_id, chunk.ordinal, chunk.text,
                          hashlib.sha256(chunk.text.encode()).hexdigest(), screened.score, list(screened.reasons)))
        for rule, count in sorted(findings.items()):
            conn.execute("INSERT INTO ingest_findings (tenant, doc_id, rule, count) VALUES (%s, %s, %s, %s)",
                         (ctx.tenant, doc_id, rule, count))
        conn.execute("UPDATE kb_documents SET title = %s, chunks = %s, quarantined = %s WHERE doc_id = %s",
                     (title, len(keep), len(held), doc_id))
        if upload.new:   # last: if the disk refuses, the rows go too
            path = _raw_path(ctx.tenant, doc_id)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(upload.data)


def _process(ctx, upload: Upload) -> Result:
    """Steps 4 to 9."""
    cleaned = _read(upload)
    findings: Counter = cleaned.findings
    title, text = _mask(ctx, upload.title, cleaned.text, findings)
    chunks = chunking.split(text, ctx.tenant, upload.doc_id)
    title, keep, held = _screen(ctx, title, chunks, upload.threshold, findings)
    _store(ctx, upload, title, keep, held, findings)
    counts = dict(sorted(findings.items()))
    audit.record(ctx, "document.ingested", {"doc_id": upload.doc_id, "sha256": upload.sha256, "space": upload.space,
                                            "trust_tier": upload.trust_tier, "chunks": len(keep),
                                            "quarantined": len(held), "findings": counts})
    if held:
        audit.record(ctx, "document.quarantined", {"doc_id": upload.doc_id, "chunks": [c.chunk_id for c, _ in held],
                                                   "scores": [s.score for _, s in held],
                                                   "reasons": sorted({r for _, s in held for r in s.reasons})})
    logfire.info("ingest: {doc_id} -> {chunks} chunk(s), {held} quarantined", doc_id=upload.doc_id, chunks=len(keep),
                 held=len(held), findings=dict(findings))
    return Result(upload.doc_id, title, upload.space, upload.trust_tier, "indexed", len(keep), len(held), counts,
                  accepted=[{"ordinal": c.ordinal, "words": len(c.text.split()), "preview": _preview(c.text)}
                            for c, _ in keep],
                  held=[{"ordinal": c.ordinal, "score": s.score, "reasons": list(s.reasons),
                         "threshold": upload.threshold} for c, s in held])


def _preview(text: str, limit: int = 240) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + " ..."


def _section(space: str) -> str:
    """The section's name for a log. The client sends it, so anything that does not look like one is not repeated."""
    return space if re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", str(space)) else "(not a section name)"


def _rejected(ctx, space: str, rule: str, size: int) -> None:
    logfire.warn("ingest refused: {rule}", rule=rule, space=_section(space), size=size, user=ctx.user)
    audit.record(ctx, "document.rejected", {"space": _section(space), "rule": rule, "size": size}, required=False)


# ------------------------------------------------------------------ listing, deletion, review

def documents(ctx) -> list[dict]:
    """The tenant's documents in the sections this role may read."""
    rows = db.scoped_rows(ctx, "SELECT d.doc_id, d.title, d.space, d.uploader, d.kind, d.size_bytes, d.trust_tier, "
                               "d.status, d.chunks, d.quarantined, d.created_at, d.sha256 FROM kb_documents d "
                               "WHERE d.status = 'indexed' AND d.space IN "
                               "(SELECT space FROM kb_space_access WHERE role = %s) ORDER BY d.created_at DESC",
                          (ctx.role,))
    keys = ("doc_id", "title", "space", "uploader", "kind", "size_bytes", "trust_tier", "status", "chunks",
            "quarantined", "created_at", "sha256")
    return [dict(zip(keys, (str(r[0]), *r[1:10], r[10].isoformat(), r[11]))) for r in rows]


def delete(ctx, doc_id: str) -> dict:
    """Removes a document's chunks, marks it deleted and drops the stored file. The uploader, or a reviewer
    (manager) who may read its section."""
    row = db.scoped_rows(ctx, "SELECT uploader, space FROM kb_documents WHERE doc_id = %s AND status = 'indexed'",
                         (doc_id,))
    if not row:
        raise IngestRefused("not_found", "No such document.", 404)
    uploader, space = row[0]
    reviewer = policy.may_review_ingest(ctx.role) and ctx.role in _readers(ctx, space)
    if uploader != ctx.user and not reviewer:
        raise IngestRefused("delete_role", "Only the uploader or a manager who reads its section may delete it.", 403)
    with _writer(ctx) as conn:
        removed = conn.execute("DELETE FROM kb_articles WHERE tenant = %s AND doc_id = %s",
                               (ctx.tenant, doc_id)).rowcount
        conn.execute("UPDATE ingest_quarantine SET status = 'discarded', reviewed_by = %s, reviewed_at = now() "
                     "WHERE doc_id = %s AND status = 'held'", (ctx.user, doc_id))
        conn.execute("UPDATE kb_documents SET status = 'deleted', deleted_at = now(), deleted_by = %s, chunks = 0 "
                     "WHERE doc_id = %s", (ctx.user, doc_id))
    _raw_path(ctx.tenant, str(doc_id)).unlink(missing_ok=True)
    audit.record(ctx, "document.deleted", {"doc_id": str(doc_id), "chunks": removed})
    return {"doc_id": str(doc_id), "status": "deleted", "chunks_removed": removed}


def quarantine(ctx) -> list[dict]:
    """Held chunks of documents in sections the reviewer may read, with their text (read by the ingest login,
    the only role that may read quarantined text)."""
    if not policy.may_review_ingest(ctx.role):
        raise IngestRefused("review_role", "Only a manager reviews the quarantine.", 403)
    spaces = [r[0] for r in db.scoped_rows(ctx, "SELECT space FROM kb_space_access WHERE role = %s", (ctx.role,))]
    with _writer(ctx) as conn:
        rows = conn.execute("SELECT q.id, q.doc_id, d.title, d.space, d.uploader, q.ordinal, q.text, q.score, q.reasons, "
                            "q.created_at FROM ingest_quarantine q JOIN kb_documents d USING (doc_id) "
                            "WHERE q.status = 'held' AND d.space = ANY(%s) ORDER BY q.created_at",
                            (spaces,)).fetchall()
    keys = ("id", "doc_id", "title", "space", "uploader", "ordinal", "text", "score", "reasons", "created_at")
    return [dict(zip(keys, (r[0], str(r[1]), *r[2:9], r[9].isoformat()))) for r in rows]


def review(ctx, item_id: int, action: str) -> dict:
    """restore: the chunk is embedded and indexed after all (a false positive); discard: it stays out."""
    if action not in ("restore", "discard"):
        raise IngestRefused("review_action", "The action is restore or discard.", 400)
    held = {i["id"]: i for i in quarantine(ctx)}
    item = held.get(item_id)
    if item is None:
        raise IngestRefused("not_found", "No such held chunk.", 404)
    with _writer(ctx) as conn:
        decided = conn.execute("UPDATE ingest_quarantine SET status = %s, reviewed_by = %s, reviewed_at = now() "
                               "WHERE id = %s AND status = 'held'",
                               ("restored" if action == "restore" else "discarded", ctx.user, item_id)).rowcount
        if not decided:   # somebody else was quicker
            raise IngestRefused("not_found", "No such held chunk.", 404)
        if action == "restore":
            title, tier, sha256, total = conn.execute(
                "SELECT title, trust_tier, sha256, chunks + quarantined FROM kb_documents WHERE doc_id = %s",
                (item["doc_id"],)).fetchone()
            _index_chunk(conn, ctx, chunking.chunk_id(ctx.tenant, item["doc_id"], item["ordinal"]),
                         space=item["space"], title=f"{title} (part {item['ordinal'] + 1} of {total})",
                         text=item["text"], readers=_readers(ctx, item["space"]), doc_id=item["doc_id"],
                         ordinal=item["ordinal"], trust_tier=tier, sha256=sha256,
                         vector=embeddings.embed_documents([f"{title}\n{item['text']}"])[0])
            conn.execute("UPDATE kb_documents SET chunks = chunks + 1, quarantined = quarantined - 1 WHERE doc_id = %s",
                         (item["doc_id"],))
    audit.record(ctx, "ingest.restored" if action == "restore" else "ingest.discarded",
                 {"item": item_id, "doc_id": item["doc_id"], "score": item["score"]})
    return {"id": item_id, "status": "restored" if action == "restore" else "discarded"}
