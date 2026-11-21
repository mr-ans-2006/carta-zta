"""Issue valid HS256 JWTs for normal users and admins."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import jwt

from common.config import JWT_ALG, JWT_SECRET

USERS = {
    "alice": "user", "bob": "user", "carol": "user",
    "attacker": "user", "mallory": "user", "scraper": "user",
    "admin1": "admin",
}


def make_token(user_id: str, role: str = None, ttl: int = 3600) -> str:
    role = role or USERS.get(user_id, "user")
    payload = {"sub": user_id, "role": role, "iat": int(time.time()),
               "exp": int(time.time()) + ttl}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


if __name__ == "__main__":
    for u, r in USERS.items():
        print(f"{u} ({r}): {make_token(u, r)}")
