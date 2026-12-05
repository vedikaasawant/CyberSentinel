from __future__ import annotations

import hashlib
import hmac

_PLACEHOLDER_SECRETS = frozenset({"", "change-me-generated-at-setup"})


def is_valid_collector_secret(secret: str | None) -> bool:
    """Return True if a non-placeholder collector HMAC secret is configured."""
    if not secret:
        return False
    return secret.strip() not in _PLACEHOLDER_SECRETS


def compute_batch_signature(secret: str, raw_body: bytes) -> str:
    """Compute lowercase hex HMAC-SHA256 signature over raw batch bytes."""
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


def verify_batch_signature(
    secret: str | None,
    raw_body: bytes,
    provided_signature: str | None,
) -> bool:
    """Verify X-CS-Signature in constant time; fail closed if secret or header is invalid."""
    if not is_valid_collector_secret(secret) or not provided_signature:
        return False
    expected = compute_batch_signature(secret.strip(), raw_body)  # type: ignore[union-attr]
    return hmac.compare_digest(expected, provided_signature.strip().lower())
