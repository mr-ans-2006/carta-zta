"""Baseline normal traffic through the PEP (port 8000)."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx

from simulator.generate_jwt import make_token

BASE = "http://127.0.0.1:8000"


def run(rounds: int = 10, delay: float = 0.30) -> list:
    results = []
    users = ["alice", "bob", "carol"]
    with httpx.Client(timeout=10, trust_env=False) as c:
        for i in range(rounds):
            for u in users:
                h = {"Authorization": f"Bearer {make_token(u)}"}
                r = c.get(f"{BASE}/api/user/profile", headers=h)
                results.append(r.status_code)
                if i % 4 == 3:
                    r = c.post(f"{BASE}/api/user/transfer", headers=h,
                               json={"to": "bob", "amount": 25.0, "note": "rent"})
                    results.append(r.status_code)
                time.sleep(delay)
    return results


if __name__ == "__main__":
    out = run(rounds=int(sys.argv[1]) if len(sys.argv) > 1 else 10)
    ok = sum(1 for s in out if s == 200)
    print(f"normal traffic: {ok}/{len(out)} requests returned 200")
