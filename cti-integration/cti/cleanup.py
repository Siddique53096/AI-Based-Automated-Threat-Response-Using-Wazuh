#!/var/ossec/framework/python/bin/python3
import json
import sqlite3
import time
from pathlib import Path

DB = Path(__file__).with_name("otx_cache.db")

def cleanup():
    if not DB.is_file():
        raise RuntimeError("CTI database missing")

    db = sqlite3.connect(str(DB), timeout=30)
    try:
        settings = dict(db.execute("SELECT name, value FROM settings"))
        threshold = settings["cleanup_threshold_bytes"]
        target = settings["cleanup_target_bytes"]
        if not 0 < target < threshold:
            raise RuntimeError("Invalid cleanup limits")

        db.execute("BEGIN IMMEDIATE")
        expired = db.execute(
            "DELETE FROM ioc_cache WHERE expires_at <= ?",
            (int(time.time()),)
        ).rowcount

        page_size = db.execute("PRAGMA page_size").fetchone()[0]
        page_count = db.execute("PRAGMA page_count").fetchone()[0]
        oversized = page_count * page_size >= threshold
        evicted = 0

        if oversized:
            while True:
                pages = db.execute("PRAGMA page_count").fetchone()[0]
                free = db.execute("PRAGMA freelist_count").fetchone()[0]
                if (pages - free) * page_size <= target:
                    break
                removed = db.execute("""
                    DELETE FROM ioc_cache WHERE id IN (
                        SELECT id FROM ioc_cache
                        ORDER BY fetched_at ASC, id ASC LIMIT 500
                    )
                """).rowcount
                evicted += removed
                if removed == 0:
                    break

        db.commit()

        # Below the threshold, SQLite reuses freed pages.
        # At the threshold, compact the database after eviction.
        if oversized:
            db.execute("VACUUM")

        return {
            "expired_deleted": expired,
            "oldest_evicted": evicted,
            "remaining_iocs": db.execute(
                "SELECT COUNT(*) FROM ioc_cache"
            ).fetchone()[0],
            "database_bytes": DB.stat().st_size
        }
    finally:
        db.close()

if __name__ == "__main__":
    print(json.dumps(cleanup(), indent=2))
