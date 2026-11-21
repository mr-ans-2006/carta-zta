"""Three attack scenarios against the PEP.

1. High-speed API enumeration — attacker, no delay, many distinct endpoints.
2. Stolen-token lateral privilege escalation — mallory (role=user) repeatedly
   hits /api/admin/secrets and posts large transfers; errors accumulate.
3. Slow-drip scraping — scraper, ~0.9s cadence, large padded query strings
   (payload anomaly) across rotating endpoints.
Each function returns the list of HTTP status codes it observed.
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx

from simulator.generate_jwt import make_token

BASE = "http://127.0.0.1:8000"
ENDPOINTS = ["/api/user/profile", "/api/admin/secrets", "/api/public/status",
             "/api/user/transfer", "/api/admin/users", "/api/user/settings",
             "/api/admin/audit", "/api/user/documents"]


def enumeration(client: httpx.Client, count: int = 120) -> list:
    h = {"Authorization": f"Bearer {make_token('attacker')}"}
    out = []
    for i in range(count):
        ep = ENDPOINTS[i % len(ENDPOINTS)]
        if ep.endswith("transfer"):
            r = client.post(f"{BASE}{ep}", headers=h, json={"to": "x", "amount": 1})
        else:
            r = client.get(f"{BASE}{ep}", headers=h)
        out.append(r.status_code)
    return out


def privilege_escalation(client: httpx.Client, count: int = 60) -> list:
    h = {"Authorization": f"Bearer {make_token('mallory')}"}
    out = []
    for i in range(count):
        r = client.get(f"{BASE}/api/admin/secrets", headers=h)
        out.append(r.status_code)
        r = client.post(f"{BASE}/api/user/transfer", headers=h,
                        json={"to": "offshore", "amount": 9000, "note": "x" * 400})
        out.append(r.status_code)
        time.sleep(0.02)
    return out


def slow_drip_scraping(client: httpx.Client, count: int = 45) -> list:
    h = {"Authorization": f"Bearer {make_token('scraper')}"}
    out = []
    pad = "q=" + ("A" * 4500)
    for i in range(count):
        ep = ENDPOINTS[i % 3]
        r = client.get(f"{BASE}{ep}?{pad}", headers=h)
        out.append(r.status_code)
        time.sleep(0.45)
    return out


RUNNERS = {"enumeration": enumeration,
           "privilege_escalation": privilege_escalation,
           "slow_drip_scraping": slow_drip_scraping}

if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "enumeration"
    with httpx.Client(timeout=10, trust_env=False) as c:
        codes = RUNNERS[name](c)
    blocked = sum(1 for s in codes if s in (403, 428))
    print(f"{name}: {len(codes)} requests, {blocked} blocked/challenged by PEP")
