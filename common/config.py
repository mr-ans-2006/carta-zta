import os

JWT_SECRET = os.environ.get("CARTA_JWT_SECRET", "carta-zta-dev-secret-2026-local-only")
JWT_ALG = "HS256"
INTERNAL_SECRET = os.environ.get("CARTA_INTERNAL_SECRET", "carta-zta-internal-pep-2026-local")
TARGET_URL = os.environ.get("CARTA_TARGET_URL", "http://127.0.0.1:8001")
PDP_URL = os.environ.get("CARTA_PDP_URL", "http://127.0.0.1:8181")
PEP_PORT = 8000
TARGET_PORT = 8001
PDP_PORT = 8181
HEARTBEAT_TTL_SECONDS = 10.0
RISK_STEP_UP = 0.30
RISK_DENY_WRITE = 0.60
RISK_DENY_ALL = 0.80
