"""结构化日志：禁止记录密码、Token、API Key、Token、连接串等秘密。"""
import logging
import sys

from app.core.config import settings

SENSITIVE_KEYS = {"password", "access_token", "refresh_token", "token", "api_key", "secret", "authorization", "credential"}


def _redact(data: dict) -> dict:
    out: dict = {}
    for k, v in data.items():
        if k.lower() in SENSITIVE_KEYS:
            out[k] = "[REDACTED]"
        else:
            out[k] = v
    return out


def setup_logging() -> logging.Logger:
    logger = logging.getLogger("security_platform")
    if logger.handlers:
        return logger
    level = logging.DEBUG if not settings.is_production else logging.INFO
    logger.setLevel(level)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    logger.addHandler(handler)
    logger.propagate = False
    return logger


logger = setup_logging()
