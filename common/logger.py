import logging
from pathlib import Path


# Project root directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Log directory
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)


def create_logger(name, filename):
    """Create and configure a project logger."""

    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        log_file = LOG_DIR / filename

        handler = logging.FileHandler(log_file)
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s"
        )

        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


# Main project loggers
event_logger = create_logger("events", "events.jsonl")
alert_logger = create_logger("alerts", "alerts.jsonl")
incident_logger = create_logger("incidents", "incidents.jsonl")
