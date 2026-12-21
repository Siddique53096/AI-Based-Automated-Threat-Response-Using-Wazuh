
import ipaddress
import json
import re
import time
from urllib.parse import quote, urlsplit

import requests
from store import get_cached, save_result
from cleanup import cleanup

API = "https://otx.alienvault.com/api/v1/indicators"
TYPES = {
    "IPv4": "IPv4", "IPv6": "IPv6",
    "Domain": "domain", "URL": "url",
    "MD5": "file", "SHA1": "file", "SHA256": "file"
}

def validate(ioc_type, value):
    if ioc_type not in TYPES or not isinstance(value, str):
        raise ValueError("Unsupported IOC")
    value = value.strip()
    if not value or len(value) > 2048:
        raise ValueError("Invalid IOC length")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Control characters in IOC")

    if ioc_type in ("IPv4", "IPv6"):
        addr = ipaddress.ip_address(value)
        expected = 4 if ioc_type == "IPv4" else 6
        if addr.version != expected or not addr.is_global:
            raise ValueError("Only public IP indicators are allowed")
        return str(addr)

    if ioc_type in ("MD5", "SHA1", "SHA256"):
        length = {"MD5": 32, "SHA1": 40, "SHA256": 64}[ioc_type]
        if not re.fullmatch(r"[a-fA-F0-9]{%d}" % length, value):
            raise ValueError("Invalid hash")
        return value.lower()

    if ioc_type == "Domain":
        value = value.rstrip(".").encode("idna").decode("ascii").lower()
        if len(value) > 253 or "." not in value:
            raise ValueError("Invalid domain")
        labels = value.split(".")
        if any(not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label
        ) for label in labels):
            raise ValueError("Invalid domain")
        if labels[-1] in ("local", "localhost", "internal", "test", "invalid"):
            raise ValueError("Local or reserved domain")
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return value
        raise ValueError("IP supplied as domain")

    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing credentials are excluded")
    try:
        addr = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        validate("Domain", parsed.hostname)
    else:
        if not addr.is_global:
            raise ValueError("Local URL excluded")
    return value

def lookup(ioc_type, value, api_key):
    value = validate(ioc_type, value)
    cleanup()
    cached = get_cached(ioc_type, value)
    if cached:
        cached["cache_hit"] = True
        return cached

    endpoint = "%s/%s/%s/general" % (
        API, TYPES[ioc_type], quote(value, safe="")
    )
    started = time.monotonic()
    with requests.get(
        endpoint,
        headers={"X-OTX-API-KEY": api_key, "Accept": "application/json"},
        timeout=(5, 5), allow_redirects=False, stream=True
    ) as response:
        if response.status_code != 200:
            raise RuntimeError("OTX_HTTP_%s" % response.status_code)

        body = bytearray()
        for chunk in response.iter_content(chunk_size=16384):
            body.extend(chunk)
            if len(body) > 2 * 1024 * 1024:
                raise RuntimeError("OTX_response_exceeds_2MB")
            if time.monotonic() - started > 20:
                raise RuntimeError("OTX_response_time_limit")
        data = json.loads(body)

    if not isinstance(data, dict):
        raise ValueError("Unexpected OTX response")

    row = save_result(ioc_type, value, data)
    cleanup()
    if row is None:
        raise RuntimeError("Cache_write_failed")
    row["cache_hit"] = False
    return row
