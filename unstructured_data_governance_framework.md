# AI-Safe Unstructured Data Governance Framework

## 1) Problem Statement
Enterprises store sensitive and high-context information in unstructured sources (PDFs, Word docs, emails, logs, contracts, SharePoint exports). Traditional RAG pipelines improve retrieval quality but do **not** decide whether content is safe, compliant, or policy-approved for AI use.

This framework introduces a **governance-first ingestion layer before RAG**:
- Deeply scans unstructured documents.
- Detects PII/sensitive/confidential content.
- Classifies and tags business context.
- Stores metadata + policy decisions in a catalog.
- Sends only approved (or transformed/redacted) text to embedding + vector retrieval.

## 2) Core Design Principles
1. **Governance before embeddings**: nothing is vectorized until policy checks pass.
2. **Default deny**: if classification is uncertain, hold for review.
3. **Least exposure**: only minimum safe text reaches agent-facing retrieval.
4. **Traceability**: every chunk in vector DB links to source doc, scan version, and policy decision.
5. **Reproducibility**: same document + same policy + same model version should produce deterministic audit records.
6. **Separation of duties**: ingestion, policy evaluation, and retrieval services are independent.

## 3) High-Level Architecture

```text
[File Sources]
  Local folder / SharePoint export / S3 / GDrive
        |
        v
[Ingestion Orchestrator]
  - file watcher / scheduled scanner
  - deduplication (hash)
  - queueing
        |
        v
[Document Processing Pipeline]
  1. Text extraction (PDF/DOCX/OCR)
  2. Structural parsing (pages, tables, sections)
  3. NLP + pattern detection (PII, secrets, legal terms)
  4. Context classification (business domain, confidentiality)
  5. Chunking + chunk-level tags
        |
        v
[Governance Catalog DB]
  - document metadata
  - sensitivity tags
  - policy decisions
  - lineage + audit
        |
        +------> [Review Console] (human-in-the-loop for uncertain docs)
        |
        v
[Policy Enforcement Layer]
  - allow / redact / mask / deny
  - retention + residency checks
        |
        v
[Embedding Service]
  - embeds only approved/redacted chunks
        |
        v
[Vector DB + Metadata Store]
        |
        v
[Agent Retrieval Gateway]
  - policy-aware retriever
  - query-time access checks
  - response filtering / redaction
```

## 4) Data Flow (End-to-End)
1. **Discover** files in local folder (or enterprise connectors).
2. **Fingerprint** (`sha256`) for dedup/version tracking.
3. **Extract** text and structure (including OCR where needed).
4. **Detect sensitive entities**:
   - PII (name, email, phone, national IDs, addresses)
   - financial identifiers (IBAN, cards)
   - credentials/secrets/tokens
   - regulated categories (health, legal, HR)
5. **Classify context**: document type, business unit, confidentiality.
6. **Policy decision at document + chunk levels**:
   - `ALLOW`: safe for embedding
   - `TRANSFORM`: redact/mask and then embed
   - `RESTRICT`: metadata only; not embeddable
   - `QUARANTINE`: block and escalate for review
7. **Persist catalog metadata** in relational/document DB.
8. **Vectorize only approved text** and store with policy-linked metadata.
9. **Serve agents only through retrieval gateway** with identity-aware filters.
10. **Audit everything** (who ingested, what was redacted, who queried what).

## 5) Recommended Component Stack

### Ingestion & Orchestration
- File watcher: `watchdog` or event-driven scanner.
- Pipeline runtime: Airflow / Prefect / Dagster / Temporal.
- Queue: Kafka / RabbitMQ / SQS.

### Document Parsing
- PDFs: `PyMuPDF`, `pdfplumber`, `Unstructured`, OCR via `Tesseract`/cloud OCR.
- DOCX: `python-docx`, Apache Tika.

### Detection & Classification
- NER + custom regex + policy rules (Presidio + spaCy + custom detectors).
- Optional LLM-assisted classification for ambiguous content.

### Catalog Database
- Relational: PostgreSQL (recommended for governance metadata and auditability).
- Optional graph model for lineage.

### Vector Layer
- Pinecone / Weaviate / Qdrant / pgvector.
- Keep vector store metadata rich (source_id, chunk_id, policy_status, owner, legal_basis).

### Retrieval & Agent Access
- A dedicated retrieval API that enforces:
  - RBAC/ABAC
  - row/chunk filters by policy
  - query and response redaction

## 6) Minimum Metadata Schema

### `documents`
- `document_id` (UUID)
- `source_uri`
- `file_name`
- `file_hash`
- `mime_type`
- `owner`
- `created_at`, `updated_at`
- `ingestion_version`
- `scan_status` (processed/review/quarantine)

### `document_classification`
- `document_id`
- `doc_type` (contract/spec/log/hr/legal/etc.)
- `confidentiality` (public/internal/confidential/restricted)
- `business_domain`
- `risk_score` (0–100)
- `regulatory_tags` (GDPR/CCPA/HIPAA/etc.)

### `chunk_catalog`
- `chunk_id`
- `document_id`
- `chunk_index`
- `char_range`
- `sensitivity_labels` (PII/PHI/PCI/secret)
- `policy_action` (allow/transform/restrict/quarantine)
- `redaction_applied` (bool)
- `embedding_status`

### `audit_events`
- `event_id`
- `event_type` (ingest/classify/redact/embed/retrieve)
- `actor` (service/user)
- `timestamp`
- `document_id/chunk_id`
- `decision_payload` (JSON)

## 7) Policy Model (Example)

```yaml
policies:
  - id: policy_hr_restricted
    match:
      business_domain: HR
      sensitivity_labels: [PII]
    action: TRANSFORM
    transform:
      - mask_personal_identifiers
    allow_embedding: true

  - id: policy_legal_privileged
    match:
      doc_type: legal
      confidentiality: restricted
    action: RESTRICT
    allow_embedding: false

  - id: policy_secret_key_block
    match:
      sensitivity_labels: [SECRET]
    action: QUARANTINE
    allow_embedding: false
```

## 8) Security Controls
- Encryption in transit (TLS) and at rest (KMS-managed keys).
- Separate keys for raw content vs vector store.
- Signed service-to-service identity (mTLS/OIDC workload identity).
- Strict secret management (Vault/KMS, no plaintext tokens).
- Access control:
  - ingestion service account
  - catalog admin
  - retrieval-only agent accounts
- Immutable audit logs to SIEM.

## 9) Agent Consumption Guardrails
Agents should **never read raw repositories directly**. They only query the retrieval gateway.

At query time:
1. authenticate caller identity,
2. evaluate access policy,
3. fetch only permitted chunks,
4. apply final response-time redaction,
5. log full retrieval trail.

## 10) Implementation Roadmap

### Phase 1: Foundation (2–4 weeks)
- Build local-folder ingestion + hash-based dedup.
- Parse PDF/DOCX and store extracted text.
- Add baseline PII detection + manual tagging.
- Persist catalog records in PostgreSQL.

### Phase 2: Governance Enforcement (3–6 weeks)
- Introduce policy engine and approval workflow.
- Chunk-level policy decisions.
- Redaction/masking transformations.
- Create audit dashboards.

### Phase 3: Controlled Vectorization (2–4 weeks)
- Embed only `ALLOW`/`TRANSFORM` chunks.
- Attach rich metadata to vector entries.
- Build retrieval gateway with identity-aware filtering.

### Phase 4: Enterprise Hardening (4–8 weeks)
- Connect enterprise sources (SharePoint/S3/GDrive).
- Add DLP/infosec connectors + SIEM integration.
- Add model risk checks and periodic reclassification.

## 11) MVP Acceptance Criteria
- ✅ A new PDF in local folder appears in catalog within SLA.
- ✅ Document contains detected sensitivity labels.
- ✅ Policy outcome exists for every chunk.
- ✅ Blocked chunks are never embedded.
- ✅ Agent can retrieve only approved chunks via gateway.
- ✅ Every retrieval event is auditable.

## 12) Suggested API Contracts (Minimal)
- `POST /ingestion/jobs` → trigger scan.
- `GET /documents/{id}` → metadata + classification + policy.
- `POST /documents/{id}/review` → human override with reason.
- `POST /embeddings/sync` → embed eligible chunks.
- `POST /retrieve` → policy-aware semantic search for agents.

## 13) Why This Solves the RAG Gap
RAG alone answers "what is relevant?" but not "what is allowed?"
This framework inserts a policy-centric catalog before embeddings, ensuring only AI-safe content reaches retrieval and generation.
