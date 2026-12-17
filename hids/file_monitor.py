from __future__ import annotations
import hashlib, json
from pathlib import Path
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

def sha256_file(path, chunk_size=1024*1024):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""): digest.update(chunk)
    return digest.hexdigest()

def build_baseline(folder, output, ignored=(), max_size_mb=25):
    folder, result = Path(folder), {}
    for path in folder.rglob("*"):
        if not path.is_file() or any(part in ignored for part in path.parts): continue
        try:
            if path.stat().st_size <= max_size_mb * 1024 * 1024: result[str(path)] = sha256_file(path)
        except OSError: pass
    Path(output).parent.mkdir(parents=True, exist_ok=True); Path(output).write_text(json.dumps(result, indent=2), encoding="utf-8"); return result

def compare_baseline(folder, baseline_path, ignored=(), max_size_mb=25):
    """Compare the current folder hashes with a saved baseline."""
    baseline_file = Path(baseline_path)
    if not baseline_file.exists():
        return {"created": [], "modified": [], "deleted": []}
    baseline = json.loads(baseline_file.read_text(encoding="utf-8"))
    current = {}
    folder_path = Path(folder)
    for path in folder_path.rglob("*"):
        if not path.is_file() or any(part in ignored for part in path.parts):
            continue
        try:
            if path.stat().st_size <= max_size_mb * 1024 * 1024:
                current[str(path)] = sha256_file(path)
        except OSError:
            pass
    return {
        "created": sorted(set(current) - set(baseline)),
        "modified": sorted(k for k in set(current) & set(baseline) if current[k] != baseline[k]),
        "deleted": sorted(set(baseline) - set(current)),
    }

class Handler(FileSystemEventHandler):
    def __init__(self, store, rules): self.store, self.rules = store, rules
    def _record(self, kind, path):
        alert = self.rules.evaluate_file(kind, path); self.store.add_event(alert.category, alert.severity, alert.title, alert.details, "watchdog")
    def on_created(self, event):
        if not event.is_directory: self._record("created", event.src_path)
    def on_modified(self, event):
        if not event.is_directory: self._record("modified", event.src_path)
    def on_deleted(self, event):
        if not event.is_directory: self._record("deleted", event.src_path)

def start(folder, store, rules):
    observer = Observer(); observer.schedule(Handler(store, rules), str(folder), recursive=True); observer.start(); return observer

