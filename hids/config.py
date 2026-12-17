from __future__ import annotations
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = {
    "monitor_folder": "",
    "database_path": "data/mini_hids.db",
    "baseline_path": "data/baseline.json",
    "poll_interval_seconds": 3,
    "process_interval_seconds": 5,
    "cpu_alert_thresholds": {"low": 10, "medium": 25, "high": 50},
    "max_file_size_mb": 25,
    "ignored_directories": [".git", "__pycache__", ".venv", "venv"],
}

def load_config(path: str | Path = ROOT / "config.json") -> dict[str, Any]:
    config = DEFAULT_CONFIG.copy()
    config_path = Path(path)
    if config_path.exists():
        config.update(json.loads(config_path.read_text(encoding="utf-8")))
    for key in ("database_path", "baseline_path"):
        config[key] = str((ROOT / config[key]).resolve()) if not Path(config[key]).is_absolute() else config[key]
    return config

