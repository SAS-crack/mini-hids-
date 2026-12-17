import tempfile
from pathlib import Path
from hids.alerts import RuleEngine
from hids.file_monitor import sha256_file, build_baseline, compare_baseline
from hids.storage import Store
from hids.process_monitor import start_monitoring, stop_monitoring

def test_hash_and_baseline():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d); f = root / "hello.txt"; f.write_text("hello", encoding="utf-8")
        assert len(sha256_file(f)) == 64
        assert str(f) in build_baseline(root, root / "baseline.json")

def test_store_and_rule():
    with tempfile.TemporaryDirectory() as d:
        store = Store(Path(d) / "x.db"); store.add_event("test", "LOW", "Title", "Details")
        assert store.recent_events()[0][3] == "Title"
        assert RuleEngine().evaluate_process({"name":"powershell.exe", "pid":1})

def test_baseline_detects_modified_created_and_deleted():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d); baseline = root / "baseline.json"
        old = root / "old.txt"; old.write_text("one", encoding="utf-8")
        changed = root / "changed.txt"; changed.write_text("one", encoding="utf-8")
        build_baseline(root, baseline)
        changed.write_text("two", encoding="utf-8")
        (root / "new.txt").write_text("new", encoding="utf-8")
        old.unlink()
        changes = compare_baseline(root, baseline)
        assert str(old) in changes["deleted"]
        assert str(changed) in changes["modified"]
        assert str(root / "new.txt") in changes["created"]

def test_process_monitor_starts_and_stops():
    with tempfile.TemporaryDirectory() as d:
        store = Store(Path(d) / "x.db")
        handle = start_monitoring(store, RuleEngine(), interval_seconds=60)
        assert handle[1].is_alive()
        stop_monitoring(handle)
        assert not handle[1].is_alive()

def test_latest_processes_only_returns_current_scan():
    with tempfile.TemporaryDirectory() as d:
        store = Store(Path(d) / "x.db")
        store.add_processes([{"pid": 1, "name": "old.exe", "cpu_percent": 99}], "old-scan")
        store.add_processes([{"pid": 2, "name": "current.exe", "cpu_percent": 1}], "current-scan")
        rows = store.latest_processes()
        assert len(rows) == 1 and rows[0][0] == 2

