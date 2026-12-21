
import json
import sqlite3
import time
from pathlib import Path

DB = Path(__file__).with_name("otx_cache.db")

def connect():
    if not DB.is_file():
        raise RuntimeError("CTI database missing")
    db = sqlite3.connect(str(DB), timeout=30)
    db.row_factory = sqlite3.Row
    return db

def get_cached(ioc_type, value):
    now = int(time.time())
    db = connect()
    try:
        with db:
            row = db.execute("""
                SELECT * FROM ioc_cache
                WHERE source='otx' AND ioc_type=? AND ioc_value=?
                  AND expires_at>?
            """, (ioc_type, value, now)).fetchone()
            if row is None:
                return None
            db.execute("""
                UPDATE ioc_cache SET last_accessed_at=? WHERE id=?
            """, (now, row["id"]))
        return dict(row)
    finally:
        db.close()

def save_result(ioc_type, value, data):
    info = data.get("pulse_info") or {}
    count = info.get("count")
    if type(count) is not int or count < 0:
        raise ValueError("Missing or invalid OTX pulse count")

    # Bound stored pulse details; retain OTX's full pulse count.
    pulses = []
    for item in (info.get("pulses") or [])[:5]:
        if not isinstance(item, dict):
            continue
        pulse = {}
        for field in ("id", "name", "description", "created", "modified",
                      "adversary", "tags", "references", "attack_ids"):
            val = item.get(field)
            if isinstance(val, str):
                pulse[field] = val[:500]
            elif isinstance(val, list):
                pulse[field] = [
                    x[:200] for x in val[:10] if isinstance(x, str)
                ]
        pulses.append(pulse)

    validation = data.get("validation") or []
    if not isinstance(validation, list):
        raise ValueError("Unexpected OTX validation format")

    validation_json = json.dumps(validation, ensure_ascii=False)
    pulses_json = json.dumps(pulses, ensure_ascii=False)
    if len((validation_json + pulses_json).encode("utf-8")) > 32768:
        raise ValueError("Normalized metadata exceeds 32 KB")

    def text_field(name):
        val = data.get(name)
        return val[:512] if isinstance(val, str) else None

    reputation = data.get("reputation")
    if type(reputation) is not int:
        reputation = None

    now = int(time.time())
    db = connect()
    try:
        with db:
            settings = dict(db.execute("SELECT name, value FROM settings"))
            ttl = settings[
                "positive_ttl_seconds" if count > 0
                else "negative_ttl_seconds"
            ]
            db.execute("""
                INSERT INTO ioc_cache (
                    source, ioc_type, ioc_value, lookup_status,
                    pulse_count, reputation, country_name, asn,
                    validation_json, pulses_json,
                    fetched_at, expires_at, last_accessed_at
                ) VALUES ('otx', ?, ?, 'success', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source, ioc_type, ioc_value) DO UPDATE SET
                    lookup_status=excluded.lookup_status,
                    pulse_count=excluded.pulse_count,
                    reputation=excluded.reputation,
                    country_name=excluded.country_name,
                    asn=excluded.asn,
                    validation_json=excluded.validation_json,
                    pulses_json=excluded.pulses_json,
                    fetched_at=excluded.fetched_at,
                    expires_at=excluded.expires_at,
                    last_accessed_at=excluded.last_accessed_at
            """, (
                ioc_type, value, count, reputation,
                text_field("country_name"), text_field("asn"),
                validation_json, pulses_json, now, now + ttl, now
            ))
    finally:
        db.close()
    return get_cached(ioc_type, value)
