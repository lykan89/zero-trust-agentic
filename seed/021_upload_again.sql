-- A document that was deleted and is uploaded again belongs to whoever uploads it now (services/ingest/pipeline.py).
-- Without these columns the first uploader stayed its owner, and the new one could not delete it.
GRANT UPDATE (uploader, title, trust_tier, created_at) ON kb_documents TO zta_ingest;
