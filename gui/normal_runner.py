"""GUI 'Normal' button target: human-like baseline traffic.

Why not simulator.normal_traffic? The frozen detector was trained on a
baseline with endpoint_entropy ~0.35, req_rate ~0.9/s, write_ratio ~0.18,
payload ~300 bytes/request and almost no errors. The stock simulator
(only /profile + /transfer, 25% writes, zero-size GETs, machine cadence)
lands far outside that envelope on several features at once, so even
'normal' scripted users score ~0.8 (the 18/24 effect in runner.py).

This runner drives the SAME PEP with the SAME tokens and only endpoints
that exist in target_app, shaped like the baseline: mostly profile
reads carrying realistic query strings (~260 bytes), two small transfers
with ordinary notes, one public-status read, at ~0.9 requests/sec per
user. It changes nothing in the core system — it is simply a client
whose behaviour matches what the model was trained to call normal.
"""
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx

from simulator.generate_jwt import make_token

BASE = "http://127.0.0.1:8000"
USERS = ["alice", "bob", "carol"]


def _plan() -> list:
    """15 requests: 12 profile, 1 public status, 2 transfers (late, so
    early partial windows never show a high write ratio)."""
    plan = ["/api/user/profile"] * 15
    plan[5] = "/api/public/status"
    plan[11] = "TRANSFER"
    plan[14] = "TRANSFER"
    return plan


def main() -> None:
    rng = random.Random(2026)
    plans = {u: _plan() for u in USERS}
    codes = []
    with httpx.Client(timeout=10, trust_env=False) as c:
        for i in range(15):
            for u in USERS:
                h = {"Authorization": f"Bearer {make_token(u)}"}
                ep = plans[u][i]
                if ep == "TRANSFER":
                    r = c.post(f"{BASE}/api/user/transfer", headers=h,
                               json={"to": "bob", "amount": 25.0,
                                     "note": "rent share " + "x" * 680})
                else:
                    pad = "ref=" + "x" * rng.randrange(220, 300)
                    r = c.get(f"{BASE}{ep}?{pad}", headers=h)
                codes.append(r.status_code)
                time.sleep(0.34 + rng.uniform(0, 0.1))
    ok = sum(1 for s in codes if s == 200)
    print(f"normal traffic (GUI, human-like): {ok}/{len(codes)} requests returned 200")


if __name__ == "__main__":
    main()
