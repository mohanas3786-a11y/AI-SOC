from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any

from app.database import SessionLocal
from app.models import EnrichmentCache

logger = logging.getLogger(__name__)

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ENRICHMENT_TTL_HOURS = int(os.getenv("ENRICHMENT_TTL_HOURS", "24"))


def _cache_lookup(key: str) -> dict[str, Any] | None:
    db = SessionLocal()
    try:
        entry = db.query(EnrichmentCache).filter(EnrichmentCache.key == key).first()
        if entry and (entry.expires_at is None or entry.expires_at > datetime.now(timezone.utc)):
            return entry.result
        return None
    except Exception:
        return None
    finally:
        db.close()


def _cache_set(key: str, provider: str, result: dict[str, Any], ttl_hours: int) -> None:
    db = SessionLocal()
    try:
        entry = EnrichmentCache(
            key=key,
            provider=provider,
            result=result,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=ttl_hours),
        )
        db.merge(entry)
        db.commit()
    except Exception:
        logger.exception("Failed to cache enrichment for key=%s", key)
    finally:
        db.close()


def enrich_ip_virustotal(ip: str) -> dict[str, Any]:
    if not VIRUSTOTAL_API_KEY:
        return {"provider": "virustotal", "error": "No API key configured"}

    cache_key = f"vt:{ip}"
    cached = _cache_lookup(cache_key)
    if cached:
        return cached

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    req = urllib.request.Request(
        url,
        headers={"x-apikey": VIRUSTOTAL_API_KEY},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            attributes = data.get("data", {}).get("attributes", {})
            result = {
                "provider": "virustotal",
                "ip": ip,
                "last_analysis_stats": attributes.get("last_analysis_stats", {}),
                "reputation": attributes.get("reputation", 0),
                "country": attributes.get("country", ""),
                "as_owner": attributes.get("as_owner", ""),
            }
            _cache_set(cache_key, "virustotal", result, ENRICHMENT_TTL_HOURS)
            return result
    except urllib.error.HTTPError as e:
        if e.code == 404:
            result = {"provider": "virustotal", "ip": ip, "error": "IP not found"}
        else:
            result = {"provider": "virustotal", "ip": ip, "error": f"HTTP {e.code}"}
        return result
    except Exception as e:
        return {"provider": "virustotal", "ip": ip, "error": str(e)}


def enrich_ip(ip: str) -> dict[str, Any]:
    return enrich_ip_virustotal(ip)
