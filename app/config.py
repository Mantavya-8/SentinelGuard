import logging
import os

LOG = logging.getLogger(__name__)


def env_int(name, default, minimum, maximum):
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except (TypeError, ValueError) as error:
        LOG.error("invalid integer environment setting",
                  extra={"setting": name, "reason": "not_an_integer"})
        raise ValueError(f"{name} must be an integer") from error
    if not minimum <= value <= maximum:
        LOG.error("environment setting outside supported range",
                  extra={"setting": name, "reason": "out_of_range"})
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value
