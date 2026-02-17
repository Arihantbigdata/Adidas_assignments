import json
import sqlite3
from pathlib import Path

from secure_rag.pipeline import GovernancePipeline


def test_governance_pipeline_blocks_and_embeds(tmp_path: Path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    sample = data_dir / "sample.txt"
    sample.write_text(
        "Employee email is jane.doe@example.com and SSN is 123-45-6789. "
        "api_key=SECRETVALUE12345 should never be embedded.",
        encoding="utf-8",
    )

    db_path = tmp_path / "catalog.db"
    pipeline = GovernancePipeline(input_dir=data_dir, db_path=db_path)
    pipeline.run()
    pipeline.catalog.close()

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    docs = cur.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
    assert docs == 1

    actions = dict(cur.execute("SELECT policy_action, COUNT(*) FROM chunk_catalog GROUP BY policy_action").fetchall())
    assert "QUARANTINE" in actions

    vectors = cur.execute("SELECT COUNT(*) FROM vectors").fetchone()[0]
    assert vectors == 0

    audits = cur.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
    assert audits >= 1

    payload = cur.execute("SELECT decision_payload FROM audit_events WHERE event_type='policy_decision' LIMIT 1").fetchone()[0]
    parsed = json.loads(payload)
    assert "action" in parsed

    conn.close()
