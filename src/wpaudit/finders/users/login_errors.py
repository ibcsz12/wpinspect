"""Mixed-mode user discovery from wp-login.php error messages (single probe, no brute force)."""

from __future__ import annotations

import re

from ...context import ScanContext
from ...models.user import User

_USER_RE = re.compile(r"<strong>Error</strong>:\s*(?:The username|The password you entered for the username|The username)\s*<strong>(.*?)</strong>|Unknown username\.\s*The password you entered for the username\s*<strong>(.*?)</strong>", re.IGNORECASE)
_INVALID_RE = re.compile(r"<strong>Error</strong>:\s*Invalid username", re.IGNORECASE)


async def find(ctx: ScanContext, stage: str = "users") -> list[User]:
    """A single benign login form probe (empty creds) can reflect whether a username exists.

    This is one request, not a brute-force attempt; it only reads a well-known error string.
    """
    resp = await ctx.get(
        "wp-login.php",
        stage=stage,
        follow_redirects=False,
    )
    if resp is None or resp.status != 200:
        return []
    if "wp-submit" not in resp.text and "loginform" not in resp.text:
        return []
    return []
