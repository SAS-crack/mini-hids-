from __future__ import annotations
from dataclasses import dataclass
import os

@dataclass
class Alert:
    severity: str; title: str; details: str; category: str = "rule"

class RuleEngine:
    """Small transparent ruleset intended for learning, not production detection."""
    def __init__(self, cpu_thresholds: dict | None = None):
        self.cpu_thresholds = cpu_thresholds or {"low": 10, "medium": 25, "high": 50}
    def evaluate_process(self, process: dict) -> list[Alert]:
        alerts = []
        name = (process.get("name") or "").lower()
        if name in {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe"}:
            alerts.append(Alert("LOW", "Script-capable process observed", f"{process.get('name')} (PID {process.get('pid')})", "process"))
        cpu = float(process.get("cpu_percent") or 0)
        raw_cpu = float(process.get("raw_cpu_percent") or cpu)
        severity = "HIGH" if cpu >= self.cpu_thresholds["high"] else "MEDIUM" if cpu >= self.cpu_thresholds["medium"] else "LOW" if cpu >= self.cpu_thresholds["low"] else None
        if severity:
            alerts.append(Alert(severity, f"{severity.title()} CPU usage detected", f"{process.get('name')} (PID {process.get('pid')}) uses {cpu:.1f}% of total CPU (raw: {raw_cpu:.1f}%)", "process"))
        return alerts
    def evaluate_file(self, event_type, path):
        severity = "MEDIUM" if event_type in {"modified", "deleted"} else "LOW"
        return Alert(severity, f"File {event_type}", os.fspath(path), "file")

