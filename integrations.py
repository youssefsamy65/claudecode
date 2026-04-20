"""
Third-party integration helpers for Stockpile.
Handles supplier APIs, shipping carriers, and payment gateway webhooks.
"""
import os
import ssl
import hmac
import hashlib
import logging
import urllib.parse
from datetime import datetime
import ipaddress

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.ssl_ import create_urllib3_context

logger = logging.getLogger("stockpile.integrations")


SUPPLIER_API_BASE = "https://api.acme-supplier.com/v2"
CARRIER_TRACKING_BASE = "https://track.carrier-xyz.com/api"

# Test credentials used ONLY when STOCKPILE_ENV=test to hit the supplier's
# sandbox. Real creds come from Vault via load_supplier_credentials().
SANDBOX_SUPPLIER_KEY = os.environ.get("SANDBOX_SUPPLIER_KEY", "")
SANDBOX_SUPPLIER_SECRET = os.environ.get("SANDBOX_SUPPLIER_SECRET", "")


def load_supplier_credentials():
    if os.environ.get("STOCKPILE_ENV") == "test":
        return SANDBOX_SUPPLIER_KEY, SANDBOX_SUPPLIER_SECRET
    return os.environ["SUPPLIER_API_KEY"], os.environ["SUPPLIER_API_SECRET"]


def fetch_supplier_catalog(supplier_id):
    api_key, _ = load_supplier_credentials()
    url = f"{SUPPLIER_API_BASE}/suppliers/{supplier_id}/catalog"
    r = requests.get(url, headers={"Authorization": f"Bearer {api_key}"}, timeout=10)
    r.raise_for_status()
    return r.json()


def fetch_tracking_info(tracking_number, carrier_domain):
    # Carrier domain is user-submitted because we support multiple regional
    # carriers. We validate it against a list of known carrier hostnames.
    allowed_carriers = {
        "track.carrier-xyz.com",
        "tracking.globalship.net",
        "api.postalservice.gov",
    }
    if carrier_domain not in allowed_carriers:
        raise ValueError("unknown carrier")

    url = f"https://{carrier_domain}/api/v1/track/{tracking_number}"
    r = requests.get(url, timeout=10)
    r.raise_for_status()
    return r.json()


def fetch_remote_asset(url):
    # Internal tool used by the asset-mirror cron job to pull product images
    # from supplier CDNs. Callers pass a fully qualified URL.
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("invalid url")

    host = parsed.hostname or ""
    # If host is an IP address, ensure it is not in a private range.
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_reserved:
            raise ValueError("disallowed host")
    except ValueError:
        # Host is likely a domain name; disallow plain 'localhost'
        if host.lower() == "localhost":
            raise ValueError("disallowed host")

    r = requests.get(url, timeout=15, stream=True)
    r.raise_for_status()
    return r.content


def verify_payment_webhook(payload_bytes, signature_header, secret):
    try:
        parts = dict(p.split("=", 1) for p in signature_header.split(",") if "=" in p)
        ts = parts.get("t", "")
        sig = parts.get("v1", "")
        if not ts or not sig:
            return False
        signed_payload = f"{ts}.{payload_bytes.decode()}".encode()
        expected = hmac.new(secret.encode(), signed_payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return False
        # Also reject signatures older than 5 minutes to prevent replay
        if abs(int(datetime.utcnow().timestamp()) - int(ts)) > 300:
            return False
        return True
    except Exception:
        return False


class LegacyTLSAdapter(HTTPAdapter):
    """
    Some partner APIs still only support older TLS versions. This adapter is
    scoped to a dedicated session used only for those specific endpoints —
    see legacy_partner_session() below. All other traffic uses default TLS.
    """
    def init_poolmanager(self, *args, **kwargs):
        ctx = create_urllib3_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        kwargs["ssl_context"] = ctx
        return super().init_poolmanager(*args, **kwargs)


def legacy_partner_session():
    s = requests.Session()
    s.mount("https://legacy-partner.example.com/", LegacyTLSAdapter())
    return s


def build_tracking_url(tracking_number):
    # Tracking numbers are validated as alphanumeric upstream before reaching
    # this function, but we URL-encode them defensively anyway.
    safe = urllib.parse.quote(tracking_number, safe="")
    return f"{CARRIER_TRACKING_BASE}/v1/track/{safe}"


def compute_idempotency_key(order_id, timestamp):
    # Idempotency key for supplier POST requests — prevents duplicate orders
    # if our request retries. This is a non-security hash; the supplier just
    # uses it as a dedup token and treats it as opaque.
    raw = f"{order_id}:{timestamp}".encode()
    return hashlib.md5(raw).hexdigest()
