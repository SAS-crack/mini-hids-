from __future__ import annotations
import time
import threading
import uuid
import psutil

def snapshot_processes(sample_seconds: float = 1.0) -> list[dict]:
    """Return meaningful CPU samples while excluding Windows PID 0."""
    rows = []
    processes = []
    for p in psutil.process_iter(["pid", "name", "username", "memory_percent", "status", "exe"]):
        try:
            if p.pid == 0:
                continue
            p.cpu_percent(interval=None)
            processes.append(p)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    if sample_seconds > 0:
        time.sleep(sample_seconds)
    for p in processes:
        try:
            info = dict(p.info)
            raw_cpu = p.cpu_percent(interval=None)
            info["raw_cpu_percent"] = raw_cpu
            info["cpu_percent"] = raw_cpu / max(1, psutil.cpu_count() or 1)
            rows.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return rows

def run_once(store, rules, sample_seconds: float = 1.0):
    rows = snapshot_processes(sample_seconds); store.add_processes(rows, snapshot_id=uuid.uuid4().hex)
    for row in rows:
        for alert in rules.evaluate_process(row): store.add_event(alert.category, alert.severity, alert.title, alert.details)
    return rows

def start_monitoring(store, rules, interval_seconds: float = 5.0):
    """Start one background process monitor and return its stop event/thread."""
    stop_event = threading.Event()

    def worker():
        while not stop_event.is_set():
            try:
                run_once(store, rules)
            except Exception as exc:
                store.add_event("system", "MEDIUM", "Process monitor error", str(exc), "process-monitor")
            stop_event.wait(max(1.0, float(interval_seconds)))

    thread = threading.Thread(target=worker, name="mini-hids-process-monitor", daemon=True)
    thread.start()
    return stop_event, thread

def stop_monitoring(handle):
    """Stop a monitor returned by start_monitoring."""
    if handle:
        stop_event, thread = handle
        stop_event.set()
        thread.join(timeout=10)

