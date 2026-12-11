"""The AI assistants this app recognises without an administrator adding them: pinned metadata.

This is a constant, not a setting, and it is never fetched or edited at run time. A change is a normal commit and release
of the app. Each entry is a dict with exactly these keys:

- `name`: the display name shown on the consent page (it must be unique, ignoring case);
- `client_id`: the vendor's published metadata URL (https, no fragment, at most 512 characters);
- `redirect_uris`: the exact redirect URIs, one string each (https, or http on a loopback host when `loopback` is true);
- `loopback`: whether loopback redirects match without the port (RFC 8252 section 7.3); set it only for a client that
  registers a local callback without a port.

`clients.validate_known` checks the shape and the tests run it on this list. It is empty until the vendors' published
documents are verified, so no assistant is known yet: every assistant connects through a client an administrator added.
"""

KNOWN_ASSISTANTS: list[dict] = []
