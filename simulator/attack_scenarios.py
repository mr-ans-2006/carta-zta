"""Three attack scenarios against the PEP.

1. High-speed API enumeration — attacker, no delay, many distinct auth endpoints.
2. Stolen-token lateral privilege escalation — mallory (role=user) repeatedly
   hits /api/admin/secrets and posts large transfers; errors accumulate.
3. Slow-drip scraping — scraper, ~0.6s cadence, oversized padded GET queries
   on /api/user/profile (pure payload anomaly, no RBAC errors).
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx

from simulator.generate_jwt import make_token

BASE = "http://127.0.0.1:8000"
ENDPOINTS = ["/api/user/profile", "/api/admin/secrets", "/api/user/transfer",
             "/api/admin/users", "/api/user/settings", "/api/admin/audit",
             "/api/user/documents", "/api/user/billing"]
SCRAPE_VIEWS = ["summary", "details", "ledger", "export"]


def _record(trace: list, t0: float, r: httpx.Response) -> None:
    risk = float(r.headers.get("X-Risk-Score", "0.0"))
    trace.append((time.time() - t0, r.status_code, risk))


def enumeration(client: httpx.Client, count: int = 120, return_trace: bool = False) -> list:
    h = {"Authorization": f"Bearer {make_token('attacker')}"}
    trace = []
    t0 = time.time()
    for i in range(count):
        ep = ENDPOINTS[i % len(ENDPOINTS)]
        if ep.endswith("transfer"):
            r = client.post(f"{BASE}{ep}", headers=h, json={"to": "x", "amount": 1})
        else:
            r = client.get(f"{BASE}{ep}", headers=h)
        _record(trace, t0, r)
    return trace if return_trace else [s for _, s, _ in trace]


def privilege_escalation(client: httpx.Client, count: int = 60, return_trace: bool = False) -> list:
    h = {"Authorization": f"Bearer {make_token('mallory')}"}
    trace = []
    t0 = time.time()
    for _ in range(count):
        r = client.get(f"{BASE}/api/admin/secrets", headers=h)
        _record(trace, t0, r)
        r = client.post(f"{BASE}/api/user/transfer", headers=h,
                        json={"to": "offshore", "amount": 9000, "note": "x" * 400})
        _record(trace, t0, r)
        time.sleep(0.02)
    return trace if return_trace else [s for _, s, _ in trace]


def slow_drip_scraping(client: httpx.Client, count: int = 35, return_trace: bool = False) -> list:
    h = {"Authorization": f"Bearer {make_token('scraper')}"}
    trace = []
    t0 = time.time()
    pad = "q=" + ("A" * 4500)
    for i in range(count):
        view = SCRAPE_VIEWS[i % len(SCRAPE_VIEWS)]
        r = client.get(f"{BASE}/api/user/profile?view={view}&{pad}", headers=h)
        _record(trace, t0, r)
        time.sleep(0.60)
    return trace if return_trace else [s for _, s, _ in trace]


RUNNERS = {"enumeration": enumeration,
           "privilege_escalation": privilege_escalation,
           "slow_drip_scraping": slow_drip_scraping}

if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "enumeration"
    with httpx.Client(timeout=10, trust_env=False) as c:
        codes = RUNNERS[name](c)
    blocked = sum(1 for s in codes if s in (403, 428))
    print(f"{name}: {len(codes)} requests, {blocked} blocked/challenged by PEP")
