"""
osint_modules.py
-----------------
Clean, error-handled wrapper functions around public/commercial OSINT data
sources. Every function returns a plain JSON-serializable dict of the shape:

    {
        "source": "<name>",
        "target": "<what was queried>",
        "success": bool,
        "data": {...} | None,
        "error": "<message>" | None
    }

This uniform envelope makes it trivial to feed results straight into the
Claude tool-calling loop in agent.py, and to serialize the full run into a
JSON report.

All network calls are wrapped with retry/backoff (tenacity) and defensive
timeouts. Missing API keys cause a graceful "skipped" result rather than a
crash, so the framework degrades cleanly when only some sources are
configured.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import dns.resolver
import requests
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

logger = logging.getLogger("osint_modules")

DEFAULT_TIMEOUT = 15
RETRYABLE_EXCEPTIONS = (requests.exceptions.ConnectionError, requests.exceptions.Timeout)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _envelope(source: str, target: str, success: bool,
              data: Optional[Dict[str, Any]] = None,
              error: Optional[str] = None) -> Dict[str, Any]:
    return {
        "source": source,
        "target": target,
        "success": success,
        "queried_at": datetime.now(timezone.utc).isoformat(),
        "data": data,
        "error": error,
    }


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_email(value: str) -> bool:
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value))


def _retry_decorator():
    return retry(
        reraise=True,
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=8),
        retry=retry_if_exception_type(RETRYABLE_EXCEPTIONS),
    )


# --------------------------------------------------------------------------- #
# VirusTotal
# --------------------------------------------------------------------------- #

@_retry_decorator()
def _vt_get(url: str, api_key: str) -> requests.Response:
    return requests.get(
        url,
        headers={"x-apikey": api_key},
        timeout=DEFAULT_TIMEOUT,
    )


def virustotal_lookup(target: str) -> Dict[str, Any]:
    """
    Query VirusTotal v3 for reputation data on a domain or IP address.
    Requires VIRUSTOTAL_API_KEY in the environment.
    """
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return _envelope("virustotal", target, False, error="VIRUSTOTAL_API_KEY not configured; skipped")

    endpoint_type = "ip_addresses" if is_ip_address(target) else "domains"
    url = f"https://www.virustotal.com/api/v3/{endpoint_type}/{target}"

    try:
        resp = _vt_get(url, api_key)
        if resp.status_code == 404:
            return _envelope("virustotal", target, True, data={"found": False})
        resp.raise_for_status()

        payload = resp.json().get("data", {}).get("attributes", {})
        stats = payload.get("last_analysis_stats", {})

        summary = {
            "found": True,
            "reputation_score": payload.get("reputation"),
            "malicious_votes": stats.get("malicious", 0),
            "suspicious_votes": stats.get("suspicious", 0),
            "harmless_votes": stats.get("harmless", 0),
            "undetected_votes": stats.get("undetected", 0),
            "categories": payload.get("categories"),
            "last_analysis_date": payload.get("last_analysis_date"),
            "tags": payload.get("tags"),
            "as_owner": payload.get("as_owner"),
            "country": payload.get("country"),
        }
        return _envelope("virustotal", target, True, data=summary)

    except requests.exceptions.HTTPError as e:
        return _envelope("virustotal", target, False, error=f"HTTP error: {e}")
    except Exception as e:  # noqa: BLE001
        logger.exception("VirusTotal lookup failed for %s", target)
        return _envelope("virustotal", target, False, error=str(e))


# --------------------------------------------------------------------------- #
# AbuseIPDB
# --------------------------------------------------------------------------- #

@_retry_decorator()
def _abuseipdb_get(ip: str, api_key: str, max_age_days: int) -> requests.Response:
    return requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": max_age_days, "verbose": True},
        timeout=DEFAULT_TIMEOUT,
    )


def abuseipdb_lookup(target: str, max_age_days: int = 90) -> Dict[str, Any]:
    """
    Query AbuseIPDB for abuse confidence score and report history of an IP.
    Requires ABUSEIPDB_API_KEY. Non-IP targets are skipped (not applicable).
    """
    if not is_ip_address(target):
        return _envelope("abuseipdb", target, False, error="Target is not an IP address; skipped")

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return _envelope("abuseipdb", target, False, error="ABUSEIPDB_API_KEY not configured; skipped")

    try:
        resp = _abuseipdb_get(target, api_key, max_age_days)
        resp.raise_for_status()
        d = resp.json().get("data", {})

        summary = {
            "abuse_confidence_score": d.get("abuseConfidenceScore"),
            "total_reports": d.get("totalReports"),
            "distinct_reporters": d.get("numDistinctUsers"),
            "country_code": d.get("countryCode"),
            "isp": d.get("isp"),
            "usage_type": d.get("usageType"),
            "is_whitelisted": d.get("isWhitelisted"),
            "last_reported_at": d.get("lastReportedAt"),
            "domain": d.get("domain"),
        }
        return _envelope("abuseipdb", target, True, data=summary)

    except requests.exceptions.HTTPError as e:
        return _envelope("abuseipdb", target, False, error=f"HTTP error: {e}")
    except Exception as e:  # noqa: BLE001
        logger.exception("AbuseIPDB lookup failed for %s", target)
        return _envelope("abuseipdb", target, False, error=str(e))


# --------------------------------------------------------------------------- #
# WHOIS
# --------------------------------------------------------------------------- #

def whois_lookup(target: str) -> Dict[str, Any]:
    """
    Perform a WHOIS lookup for a domain name (registrar, creation/expiry
    dates, name servers, registrant org where publicly available).
    """
    if is_ip_address(target):
        return _envelope("whois", target, False, error="WHOIS lookup expects a domain, not an IP; skipped")

    try:
        import whois as pywhois  # python-whois; imported lazily so the
        # module doesn't hard-fail if the optional dependency is missing.
    except ImportError:
        return _envelope("whois", target, False, error="python-whois package not installed")

    try:
        w = pywhois.whois(target)
        if not w or not w.domain_name:
            return _envelope("whois", target, True, data={"found": False})

        def _fmt(value):
            if isinstance(value, list):
                value = value[0] if value else None
            if isinstance(value, datetime):
                return value.isoformat()
            return value

        summary = {
            "found": True,
            "domain_name": _fmt(w.domain_name),
            "registrar": _fmt(w.registrar),
            "creation_date": _fmt(w.creation_date),
            "expiration_date": _fmt(w.expiration_date),
            "updated_date": _fmt(w.updated_date),
            "name_servers": w.name_servers if isinstance(w.name_servers, list) else [w.name_servers] if w.name_servers else [],
            "org": _fmt(getattr(w, "org", None)),
            "country": _fmt(getattr(w, "country", None)),
            "status": w.status if isinstance(w.status, list) else [w.status] if w.status else [],
        }
        return _envelope("whois", target, True, data=summary)

    except Exception as e:  # noqa: BLE001
        logger.exception("WHOIS lookup failed for %s", target)
        return _envelope("whois", target, False, error=str(e))


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #

def dns_lookup(target: str) -> Dict[str, Any]:
    """
    Resolve common DNS record types (A, AAAA, MX, NS, TXT, CNAME) for a
    domain using dnspython. Applies its own short timeouts per record type
    so one slow/missing record type doesn't stall the whole lookup.
    """
    if is_ip_address(target):
        return _envelope("dns", target, False, error="DNS lookup expects a domain, not an IP; skipped")

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
    results: Dict[str, Any] = {}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    try:
        for rtype in record_types:
            try:
                answers = resolver.resolve(target, rtype)
                results[rtype] = sorted(str(r).strip('"') for r in answers)
            except dns.resolver.NoAnswer:
                results[rtype] = []
            except dns.resolver.NXDOMAIN:
                return _envelope("dns", target, True, data={"found": False})
            except dns.exception.Timeout:
                results[rtype] = None  # explicit "unknown" rather than silently missing

        return _envelope("dns", target, True, data={"found": True, "records": results})

    except Exception as e:  # noqa: BLE001
        logger.exception("DNS lookup failed for %s", target)
        return _envelope("dns", target, False, error=str(e))


def reverse_dns_lookup(target: str) -> Dict[str, Any]:
    """Reverse-resolve an IP address to a hostname (PTR record), if any."""
    if not is_ip_address(target):
        return _envelope("reverse_dns", target, False, error="Target is not an IP address; skipped")

    try:
        hostname, _, _ = socket.gethostbyaddr(target)
        return _envelope("reverse_dns", target, True, data={"hostname": hostname})
    except socket.herror:
        return _envelope("reverse_dns", target, True, data={"hostname": None})
    except Exception as e:  # noqa: BLE001
        return _envelope("reverse_dns", target, False, error=str(e))


# --------------------------------------------------------------------------- #
# Have I Been Pwned (breach exposure for an email address)
# --------------------------------------------------------------------------- #

@_retry_decorator()
def _hibp_get(email: str, api_key: str) -> requests.Response:
    return requests.get(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
        headers={
            "hibp-api-key": api_key,
            "user-agent": "osint-framework/1.0",
        },
        params={"truncateResponse": "false"},
        timeout=DEFAULT_TIMEOUT,
    )


def hibp_breach_lookup(target: str) -> Dict[str, Any]:
    """
    Check an email address against Have I Been Pwned's breach corpus.
    Requires HIBP_API_KEY (paid tier). Non-email targets are skipped.
    """
    if not is_email(target):
        return _envelope("hibp", target, False, error="Target is not an email address; skipped")

    api_key = os.getenv("HIBP_API_KEY", "").strip()
    if not api_key:
        return _envelope("hibp", target, False, error="HIBP_API_KEY not configured; skipped")

    try:
        resp = _hibp_get(target, api_key)
        if resp.status_code == 404:
            return _envelope("hibp", target, True, data={"breached": False, "breaches": []})
        resp.raise_for_status()

        breaches = resp.json()
        summary = {
            "breached": True,
            "breach_count": len(breaches),
            "breaches": [
                {
                    "name": b.get("Name"),
                    "domain": b.get("Domain"),
                    "breach_date": b.get("BreachDate"),
                    "data_classes": b.get("DataClasses"),
                    "is_sensitive": b.get("IsSensitive"),
                    "is_verified": b.get("IsVerified"),
                }
                for b in breaches
            ],
        }
        return _envelope("hibp", target, True, data=summary)

    except requests.exceptions.HTTPError as e:
        return _envelope("hibp", target, False, error=f"HTTP error: {e}")
    except Exception as e:  # noqa: BLE001
        logger.exception("HIBP lookup failed for %s", target)
        return _envelope("hibp", target, False, error=str(e))


# --------------------------------------------------------------------------- #
# Public username footprint check (lightweight, no auth required)
# --------------------------------------------------------------------------- #

# A small, conservative set of platforms that expose a simple "does this
# profile URL exist" signal via HTTP status code. This is intentionally
# limited to public profile-existence checks, not scraping of profile
# content, and is meant as a low-confidence pivot/lead generator only.
_USERNAME_PLATFORMS = {
    "github": "https://github.com/{u}",
    "gitlab": "https://gitlab.com/{u}",
    "reddit": "https://www.reddit.com/user/{u}/about.json",
    "hackernews": "https://hacker-news.firebaseio.com/v0/user/{u}.json",
}


def username_footprint(target: str) -> Dict[str, Any]:
    """
    Check whether a username resolves to a public profile on a small set
    of platforms. Uses HTTP status/JSON-existence checks only — no
    scraping of profile content. Useful as a low-confidence pivot point,
    not as authoritative attribution.
    """
    results = {}
    for platform, url_template in _USERNAME_PLATFORMS.items():
        url = url_template.format(u=target)
        try:
            resp = requests.get(
                url,
                timeout=DEFAULT_TIMEOUT,
                headers={"user-agent": "osint-framework/1.0"},
            )
            if platform == "hackernews":
                exists = resp.status_code == 200 and resp.text.strip() != "null"
            else:
                exists = resp.status_code == 200
            results[platform] = {"exists": exists, "url": url if exists else None}
        except Exception as e:  # noqa: BLE001
            results[platform] = {"exists": None, "error": str(e)}

    return _envelope("username_footprint", target, True, data=results)
