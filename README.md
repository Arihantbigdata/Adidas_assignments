# Secure RAG Governance MVP

This repository now includes a runnable MVP pipeline that enforces **governance before vectorization** for unstructured files.

## What it does
- Scans a local folder recursively for `.txt`, `.pdf`, and `.docx` files.
- Extracts text and chunks content.
- Detects sensitive entities (email, phone, SSN, credit-card-like values, secret tokens).
- Applies policy decisions per chunk:
  - `ALLOW`
  - `TRANSFORM` (redacts detected sensitive entities)
  - `QUARANTINE` (blocks embedding)
- Stores catalog metadata and audit records in SQLite.
- Embeds only approved/transformed chunks and stores vectors in catalog.

## Run
```bash
python -m secure_rag.pipeline --input-dir ./data --db-path ./catalog.db
```

## Query catalog quickly
```sql
SELECT file_name, scan_status FROM documents;
SELECT policy_action, COUNT(*) FROM chunk_catalog GROUP BY policy_action;
SELECT COUNT(*) FROM vectors;
```

## Notes
- PDF processing requires `pypdf`.
- DOCX processing requires `python-docx`.
- If these are missing, processing those file types raises a clear runtime error.
