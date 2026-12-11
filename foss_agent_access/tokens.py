"""Codes, access tokens and refresh tokens: generation, hashing, parsing, PKCE.

A token is `faa_<kind>_<id>.<secret>`. The id (128 random bits) finds the row; the secret has 256 random bits from
`secrets`; only the SHA-256 of the whole token is stored, and hashes are compared in constant time.
"""

import base64
import hashlib
import hmac
import re
import secrets

PREFIX = "faa_"
ACCESS, REFRESH, CODE = "at", "rt", "cd"
_TOKEN = re.compile(r"faa_(at|rt|cd)_([0-9a-f]{32})\.([A-Za-z0-9_-]{43})")
_PKCE = re.compile(r"[A-Za-z0-9._~-]{43,128}")


def new_id():
	return secrets.token_hex(16)


def digest(token):
	return hashlib.sha256(token.encode()).hexdigest()


def mint(kind, ident):
	"""A new token for the row `ident` and its hash."""
	token = f"{PREFIX}{kind}_{ident}.{secrets.token_urlsafe(32)}"
	return token, digest(token)


def looks_ours(token):
	return isinstance(token, str) and token.startswith(PREFIX)


def parse(token, kind):
	"""The row id of a well-formed token of this kind, else None."""
	match = _TOKEN.fullmatch(token) if isinstance(token, str) else None
	return match.group(2) if match and match.group(1) == kind else None


def equal(a, b):
	"""Constant-time comparison of two strings; anything else is unequal."""
	return isinstance(a, str) and isinstance(b, str) and hmac.compare_digest(a.encode(), b.encode())


def valid_pkce_value(value):
	"""A code challenge or verifier: 43 to 128 characters of the unreserved set (RFC 7636)."""
	return isinstance(value, str) and _PKCE.fullmatch(value) is not None


def s256(verifier):
	return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
