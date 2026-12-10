"""The AI assistants this app recognises without an administrator adding them: pinned metadata.

This is a constant, not a setting, and it is never fetched or edited at run time. When it is filled (work package A2 of the
plan), each entry holds the display name, the `client_id` (the vendor's published metadata URL), the exact redirect URIs and
whether loopback redirects match without the port (RFC 8252 section 7.3). A change is a normal commit and release of the app.
It is empty in the skeleton, so no assistant is known yet.
"""

KNOWN_ASSISTANTS: list[dict] = []
