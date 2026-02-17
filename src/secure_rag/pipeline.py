from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List


PII_PATTERNS = {
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "PHONE": re.compile(r"\b(?:\+?\d{1,3}[ -]?)?(?:\(?\d{3}\)?[ -]?)\d{3}[ -]?\d{4}\b"),
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "CREDIT_CARD": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "SECRET_TOKEN": re.compile(r"\b(?:api[_-]?key|token|secret)\s*[:=]\s*[A-Za-z0-9_\-]{8,}\b", re.IGNORECASE),
}


@dataclass
class ChunkDecision:
    chunk_index: int
    text: str
    labels: list[str]
    policy_action: str
    redacted_text: str


class GovernanceCatalog:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self._create_schema()

    def _create_schema(self) -> None:
        cur = self.conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS documents (
                document_id TEXT PRIMARY KEY,
                source_uri TEXT NOT NULL,
                file_name TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                owner TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                ingestion_version INTEGER NOT NULL,
                scan_status TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS document_classification (
                document_id TEXT NOT NULL,
                doc_type TEXT,
                confidentiality TEXT,
                business_domain TEXT,
                risk_score INTEGER,
                regulatory_tags TEXT,
                FOREIGN KEY(document_id) REFERENCES documents(document_id)
            );

            CREATE TABLE IF NOT EXISTS chunk_catalog (
                chunk_id TEXT PRIMARY KEY,
                document_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                char_range TEXT,
                sensitivity_labels TEXT,
                policy_action TEXT NOT NULL,
                redaction_applied INTEGER NOT NULL,
                embedding_status TEXT NOT NULL,
                FOREIGN KEY(document_id) REFERENCES documents(document_id)
            );

            CREATE TABLE IF NOT EXISTS vectors (
                vector_id TEXT PRIMARY KEY,
                chunk_id TEXT NOT NULL,
                document_id TEXT NOT NULL,
                vector TEXT NOT NULL,
                source_preview TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(chunk_id) REFERENCES chunk_catalog(chunk_id)
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                document_id TEXT,
                chunk_id TEXT,
                decision_payload TEXT
            );
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


class UnstructuredProcessor:
    def __init__(self, chunk_size: int = 1000):
        self.chunk_size = chunk_size

    def read_file(self, path: Path) -> str:
        suffix = path.suffix.lower()
        if suffix == ".txt":
            return path.read_text(encoding="utf-8", errors="ignore")
        if suffix == ".pdf":
            return self._read_pdf(path)
        if suffix == ".docx":
            return self._read_docx(path)
        raise ValueError(f"Unsupported file type: {path.suffix}")

    def _read_pdf(self, path: Path) -> str:
        try:
            from pypdf import PdfReader  # type: ignore
        except Exception as exc:
            raise RuntimeError("pypdf is required to process PDF files") from exc

        reader = PdfReader(str(path))
        pages = [page.extract_text() or "" for page in reader.pages]
        return "\n".join(pages)

    def _read_docx(self, path: Path) -> str:
        try:
            import docx  # type: ignore
        except Exception as exc:
            raise RuntimeError("python-docx is required to process DOCX files") from exc

        document = docx.Document(str(path))
        return "\n".join(p.text for p in document.paragraphs)

    def chunk_text(self, text: str) -> List[str]:
        cleaned = re.sub(r"\s+", " ", text).strip()
        if not cleaned:
            return []
        return [cleaned[i : i + self.chunk_size] for i in range(0, len(cleaned), self.chunk_size)]


class PolicyEngine:
    def classify_document(self, file_name: str, text: str) -> dict:
        lowered = text.lower()
        doc_type = "general"
        if "contract" in lowered:
            doc_type = "contract"
        elif "invoice" in lowered:
            doc_type = "finance"
        elif "employee" in lowered or "hr" in lowered:
            doc_type = "hr"

        confidentiality = "internal"
        if any(k in lowered for k in ["confidential", "attorney-client", "restricted"]):
            confidentiality = "restricted"

        regulatory_tags = []
        if re.search(PII_PATTERNS["SSN"], text):
            regulatory_tags.append("GDPR")
        if re.search(PII_PATTERNS["CREDIT_CARD"], text):
            regulatory_tags.append("PCI-DSS")

        risk_score = min(100, len(self.detect_labels(text)) * 25)

        return {
            "doc_type": doc_type,
            "confidentiality": confidentiality,
            "business_domain": doc_type,
            "risk_score": risk_score,
            "regulatory_tags": sorted(set(regulatory_tags)),
        }

    def detect_labels(self, text: str) -> list[str]:
        labels = []
        for label, pattern in PII_PATTERNS.items():
            if pattern.search(text):
                labels.append(label)
        return labels

    def decide_chunk_policy(self, chunk: str) -> ChunkDecision:
        labels = self.detect_labels(chunk)
        action = "ALLOW"
        redacted = chunk

        if "SECRET_TOKEN" in labels:
            action = "QUARANTINE"
        elif any(label in labels for label in ["SSN", "CREDIT_CARD"]):
            action = "TRANSFORM"
            redacted = self._redact(chunk)
        elif any(label in labels for label in ["EMAIL", "PHONE"]):
            action = "TRANSFORM"
            redacted = self._redact(chunk)

        return ChunkDecision(chunk_index=-1, text=chunk, labels=labels, policy_action=action, redacted_text=redacted)

    def _redact(self, text: str) -> str:
        redacted = text
        for label, pattern in PII_PATTERNS.items():
            token = f"[REDACTED_{label}]"
            redacted = pattern.sub(token, redacted)
        return redacted


class Embedder:
    """Deterministic, dependency-free embedder for MVP demos."""

    def __init__(self, dimensions: int = 64):
        self.dimensions = dimensions

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dimensions
        for word in re.findall(r"\w+", text.lower()):
            idx = int(hashlib.sha256(word.encode("utf-8")).hexdigest(), 16) % self.dimensions
            vec[idx] += 1.0
        norm = sum(v * v for v in vec) ** 0.5
        if norm > 0:
            vec = [v / norm for v in vec]
        return vec


class GovernancePipeline:
    def __init__(self, input_dir: Path, db_path: Path, actor: str = "pipeline-service"):
        self.input_dir = input_dir
        self.catalog = GovernanceCatalog(db_path)
        self.processor = UnstructuredProcessor()
        self.policy_engine = PolicyEngine()
        self.embedder = Embedder()
        self.actor = actor

    def run(self) -> None:
        for file_path in self._discover_files():
            self._process_document(file_path)

    def _discover_files(self) -> Iterable[Path]:
        for path in sorted(self.input_dir.glob("**/*")):
            if path.is_file() and path.suffix.lower() in {".txt", ".pdf", ".docx"}:
                yield path

    def _process_document(self, file_path: Path) -> None:
        file_hash = hashlib.sha256(file_path.read_bytes()).hexdigest()
        if self._document_exists(file_hash):
            return

        text = self.processor.read_file(file_path)
        doc_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()

        self.catalog.conn.execute(
            """
            INSERT INTO documents (document_id, source_uri, file_name, file_hash, mime_type, owner, created_at, updated_at, ingestion_version, scan_status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (doc_id, str(file_path), file_path.name, file_hash, self._mime_from_suffix(file_path.suffix), os.getenv("USER", "unknown"), now, now, 1, "processed"),
        )

        classification = self.policy_engine.classify_document(file_path.name, text)
        self.catalog.conn.execute(
            """
            INSERT INTO document_classification (document_id, doc_type, confidentiality, business_domain, risk_score, regulatory_tags)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                doc_id,
                classification["doc_type"],
                classification["confidentiality"],
                classification["business_domain"],
                classification["risk_score"],
                json.dumps(classification["regulatory_tags"]),
            ),
        )

        chunks = self.processor.chunk_text(text)
        for idx, chunk in enumerate(chunks):
            decision = self.policy_engine.decide_chunk_policy(chunk)
            decision.chunk_index = idx
            chunk_id = str(uuid.uuid4())
            self.catalog.conn.execute(
                """
                INSERT INTO chunk_catalog (chunk_id, document_id, chunk_index, char_range, sensitivity_labels, policy_action, redaction_applied, embedding_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    chunk_id,
                    doc_id,
                    idx,
                    f"{idx*self.processor.chunk_size}-{(idx+1)*self.processor.chunk_size}",
                    json.dumps(decision.labels),
                    decision.policy_action,
                    int(decision.redacted_text != decision.text),
                    "embedded" if decision.policy_action in {"ALLOW", "TRANSFORM"} else "blocked",
                ),
            )

            self._write_audit(
                event_type="policy_decision",
                document_id=doc_id,
                chunk_id=chunk_id,
                payload={
                    "labels": decision.labels,
                    "action": decision.policy_action,
                },
            )

            if decision.policy_action in {"ALLOW", "TRANSFORM"}:
                vector = self.embedder.embed(decision.redacted_text)
                self.catalog.conn.execute(
                    """
                    INSERT INTO vectors (vector_id, chunk_id, document_id, vector, source_preview, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        chunk_id,
                        doc_id,
                        json.dumps(vector),
                        decision.redacted_text[:300],
                        now,
                    ),
                )

        self._write_audit("ingest_document", doc_id, None, {"file": file_path.name})
        self.catalog.conn.commit()

    def _write_audit(self, event_type: str, document_id: str | None, chunk_id: str | None, payload: dict) -> None:
        self.catalog.conn.execute(
            """
            INSERT INTO audit_events (event_id, event_type, actor, timestamp, document_id, chunk_id, decision_payload)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                event_type,
                self.actor,
                datetime.now(timezone.utc).isoformat(),
                document_id,
                chunk_id,
                json.dumps(payload),
            ),
        )

    def _document_exists(self, file_hash: str) -> bool:
        row = self.catalog.conn.execute("SELECT 1 FROM documents WHERE file_hash = ? LIMIT 1", (file_hash,)).fetchone()
        return bool(row)

    @staticmethod
    def _mime_from_suffix(suffix: str) -> str:
        suffix = suffix.lower()
        if suffix == ".pdf":
            return "application/pdf"
        if suffix == ".docx":
            return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        return "text/plain"


def main() -> None:
    parser = argparse.ArgumentParser(description="Governance-first unstructured data ingestion pipeline")
    parser.add_argument("--input-dir", required=True, help="Folder containing files to scan")
    parser.add_argument("--db-path", default="catalog.db", help="SQLite catalog path")
    args = parser.parse_args()

    pipeline = GovernancePipeline(input_dir=Path(args.input_dir), db_path=Path(args.db_path))
    pipeline.run()
    pipeline.catalog.close()


if __name__ == "__main__":
    main()
