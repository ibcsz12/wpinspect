"""User-Agent pool: a fixed custom UA or random rotation from the bundled list."""

from __future__ import annotations

import random
from pathlib import Path

_DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "user_agents.txt"
_FALLBACK = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
]


def load_user_agents(path: Path | None = None) -> list[str]:
    target = path or _DATA_FILE
    try:
        agents = [
            line.strip()
            for line in target.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    except OSError:
        agents = []
    return agents or list(_FALLBACK)


class UserAgentPool:
    def __init__(self, fixed: str | None = None, rotate: bool = False, agents: list[str] | None = None) -> None:
        self.fixed = fixed
        self.rotate = rotate
        self.agents = agents or load_user_agents()
        self._index = 0

    def next(self) -> str:
        if self.fixed:
            return self.fixed
        if self.rotate:
            ua = self.agents[self._index % len(self.agents)]
            self._index += 1
            return ua
        return self.agents[0]

    def random(self) -> str:
        return self.fixed or random.choice(self.agents)
