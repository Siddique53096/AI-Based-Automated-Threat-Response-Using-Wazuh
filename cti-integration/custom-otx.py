#!/var/ossec/framework/python/bin/python3
import fcntl
import ipaddress
import json
import os
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path("/var/ossec")
CTI = ROOT / "integrations/cti"
sys.path.insert(0, str(CTI))
from client import lookup, validate

def diagnostic(message):
    # Bounded diagnostics; never log arguments, API keys or full alerts.
    with open(CTI / "diagnostic.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        log = CTI / "diagnostic.log"
        if log.exists() and log.stat().st_size >= 262144:
            os.replace(log, CTI / "diagnostic.log.1")
        with open(log, "a") as output:
            output.write(datetime.now(timezone.utc).isoformat()
                         + " " + message[:300] + "\n")

def extract(alert):
    found = []
    seen = set()
    def add(kind, value):
        if not isinstance(value, str) or len(found) >= 3:
            return
        try:
            value = validate(kind, value)
        except (ValueError, UnicodeError):
            return
        key = (kind, value)
        if key not in seen:
            seen.add(key)
            found.append(key)

    def add_ip(value):
        try:
            addr = ipaddress.ip_address(value)
            add("IPv4" if addr.version == 4 else "IPv6", str(addr))
        except (ValueError, TypeError):
            pass

    data = alert.get("data") or {}
    if not isinstance(data, dict):
        return found

    # Explicit test/decoded fields; do not scan all alert text.
    if data.get("ioc_type") and data.get("ioc_value"):
        add(data["ioc_type"], data["ioc_value"])

    sc = alert.get("syscheck") or {}
    for field, kind in (("sha256_after", "SHA256"),
                        ("sha1_after", "SHA1"), ("md5_after", "MD5")):
        if isinstance(sc, dict) and sc.get(field):
            add(kind, sc[field])
            break

    for field in ("srcip", "src_ip", "source_ip",
                  "dstip", "dst_ip", "destination_ip"):
        if data.get(field):
            add_ip(data[field])

    for field in ("domain", "query_name"):
        add("Domain", data.get(field))
    # URLs are opt-in through ioc_type/ioc_value for now, to avoid
    # automatically sending query strings containing private data.
    for field, kind in (("sha256", "SHA256"), ("sha1", "SHA1"),
                        ("md5", "MD5")):
        if data.get(field):
            add(kind, data[field])
            break

    win = data.get("win") or {}
    event = win.get("eventdata") or {} if isinstance(win, dict) else {}
    if isinstance(event, dict):
        for field in ("destinationIp", "sourceIp"):
            if event.get(field):
                add_ip(event[field])
        add("Domain", event.get("queryName"))

        hashes = event.get("hashes", "")
        if isinstance(hashes, str):
            hash_types = {"SHA256": "SHA256", "SHA1": "SHA1", "MD5": "MD5"}
            for item in hashes.split(","):
                key, sep, value = item.strip().partition("=")
                if sep and key.strip().upper() in hash_types:
                    add(hash_types[key.strip().upper()], value.strip())

    return found

def send(alert, row):
    validation = json.loads(row["validation_json"])
    count = row["pulse_count"]
    assessment = ("review_required" if validation else "pulse_match") \
        if count > 0 else "no_pulse_match"

    otx = {
        "source": "AlienVault OTX",
        "indicator": row["ioc_value"],
        "type": row["ioc_type"],
        "lookup_status": row["lookup_status"],
        "pulse_count": count,
        "assessment": assessment,
        "validation_present": bool(validation),
        "cache_hit": row["cache_hit"],
        "fetched_at": row["fetched_at"],
        "expires_at": row["expires_at"],
        "original_alert_id": str(alert.get("id", ""))[:128],
        "original_rule_id": str((alert.get("rule") or {}).get("id", ""))[:32]
    }
    for field in ("reputation", "country_name", "asn"):
        if row[field] is not None:
            otx[field] = row[field]

    # Keep queue event compact; full normalized context stays in SQLite.
    pulses = json.loads(row["pulses_json"])
    otx["pulse_ids"] = ",".join(
        str(p.get("id", ""))[:64] for p in pulses[:5]
    )
    payload = json.dumps(
        {"integration": "otx", "otx": otx}, ensure_ascii=True
    )
    agent = alert.get("agent") or {}
    agent_id = str(agent.get("id", "000"))
    if agent_id != "000" and agent_id.isdigit():
        def clean(value):
            return str(value).replace("\n", "").replace("\r", "") \
                .replace(":", "_").replace("]", "_")[:128]
        header = "1:[%s] (%s) %s->custom-otx:" % (
            agent_id, clean(agent.get("name", "unknown")),
            clean(agent.get("ip") or "any")
        )
    else:
        header = "1:custom-otx:"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.connect(str(ROOT / "queue/sockets/queue"))
        sock.sendall((header + payload).encode("utf-8"))

def main():
    os.umask(0o027)
    if len(sys.argv) < 3 or not sys.argv[2]:
        diagnostic("Missing alert path or API key")
        return
    with open(sys.argv[1]) as source:
        alert = json.load(source)

    data = alert.get("data") or {}
    groups = (alert.get("rule") or {}).get("groups") or []
    if (alert.get("integration") == "otx"
        or (isinstance(data, dict) and data.get("integration") == "otx")
        or "otx" in groups
        or str(alert.get("location", "")).endswith("custom-otx")):
        return

    for kind, value in extract(alert):
        try:
            row = lookup(kind, value, sys.argv[2])
            send(alert, row)
            diagnostic("Enrichment sent; type=%s cache_hit=%s"
                       % (kind, row["cache_hit"]))
        except Exception as exc:
            # Exception type only: request exceptions can contain URLs.
            diagnostic("Enrichment failed: " + type(exc).__name__)

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        diagnostic("Integration failed: " + type(exc).__name__)
        sys.exit(1)
