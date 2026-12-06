import os
import socket

_DEFAULT_JWT_SECRET = "carta-zta-dev-secret-2026-local-only"
_DEFAULT_INTERNAL_SECRET = "carta-zta-internal-pep-2026-local"

JWT_SECRET = os.environ.get("CARTA_JWT_SECRET", _DEFAULT_JWT_SECRET)
JWT_ALG = "HS256"
INTERNAL_SECRET = os.environ.get("CARTA_INTERNAL_SECRET", _DEFAULT_INTERNAL_SECRET)
USING_DEFAULT_SECRETS = (
    JWT_SECRET == _DEFAULT_JWT_SECRET or INTERNAL_SECRET == _DEFAULT_INTERNAL_SECRET
)
TARGET_URL = os.environ.get("CARTA_TARGET_URL", "http://127.0.0.1:8001")
PDP_URL = os.environ.get("CARTA_PDP_URL", "http://127.0.0.1:8181")
PEP_PORT = 8000
TARGET_PORT = 8001
PDP_PORT = 8181
HEARTBEAT_TTL_SECONDS = 10.0
RISK_STEP_UP = 0.30
RISK_DENY_WRITE = 0.60
RISK_DENY_ALL = 0.80


def port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"
