"""WordPress user model."""

from __future__ import annotations

from pydantic import BaseModel


class User(BaseModel):
    id: int | None = None
    slug: str
    display_name: str | None = None
    source: str = ""
