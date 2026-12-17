from pathlib import Path
import csv
import io
import streamlit as st

from hids.config import load_config
from hids.storage import Store
from hids.alerts import RuleEngine
from hids.process_monitor import run_once, start_monitoring, stop_monitoring
from hids.file_monitor import start, build_baseline, compare_baseline

st.set_page_config(page_title="Mini-HIDS Security Monitor", page_icon="🛡️", layout="wide")
st.title("🛡️ Mini-HIDS Security Monitor")
st.caption("Educational host-based intrusion detection prototype: processes, file integrity, and rule-based alerts.")

cfg = load_config(); store = Store(cfg["database_path"])
if "process_monitor" not in st.session_state: st.session_state.process_monitor = None
if "observer" not in st.session_state: st.session_state.observer = None

with st.sidebar:
    st.header("Configuration")
    folder = st.text_input("Monitored folder", cfg.get("monitor_folder", ""))
    interval = st.number_input("Process interval (seconds)", min_value=2, max_value=3600, value=int(cfg.get("process_interval_seconds", 5)))
    thresholds = cfg.get("cpu_alert_thresholds", {"low": 10, "medium": 25, "high": 50})
    st.divider()
    st.info("Create a baseline before checking file integrity. Changes are recorded as security events.")

monitoring = st.session_state.process_monitor is not None
rules = RuleEngine(thresholds)
st.info(f"Process monitoring is **{'RUNNING' if monitoring else 'STOPPED'}** · interval: **{interval}s**")
tab_process, tab_files, tab_alerts, tab_status = st.tabs(["Process Monitoring", "File Integrity", "Security Alerts", "System Status"])

with tab_process:
    st.subheader("Process Monitoring")
    st.caption(f"CPU is percentage of total system capacity. Thresholds: LOW ≥ {thresholds['low']}%, MEDIUM ≥ {thresholds['medium']}%, HIGH ≥ {thresholds['high']}%.")
    p1, p2, p3 = st.columns(3)
    with p1:
        if st.button("▶ Start monitoring", disabled=monitoring, use_container_width=True):
            st.session_state.process_monitor = start_monitoring(store, rules, interval); st.rerun()
    with p2:
        if st.button("■ Stop monitoring", disabled=not monitoring, use_container_width=True):
            stop_monitoring(st.session_state.process_monitor); st.session_state.process_monitor = None; st.rerun()
    with p3:
        if st.button("Scan once now", use_container_width=True):
            st.success(f"Captured {len(run_once(store, rules))} processes.")
    process_rows = [{"PID": r[0], "Process Name": r[1], "User": r[2], "CPU (% total)": r[3], "Memory (%)": r[4], "Status": r[5], "Executable Path": r[6]} for r in store.latest_processes(200)]
    st.dataframe(process_rows, width="stretch", hide_index=True)

with tab_files:
    st.subheader("File Integrity Monitoring")
    valid_folder = bool(folder and Path(folder).is_dir())
    f1, f2, f3 = st.columns(3)
    with f1:
        if st.button("Create / refresh baseline", disabled=not valid_folder, use_container_width=True):
            count = len(build_baseline(folder, cfg["baseline_path"], cfg["ignored_directories"], cfg["max_file_size_mb"]))
            st.success(f"Baseline saved with {count} files.")
    with f2:
        if st.button("Check integrity now", disabled=not valid_folder, use_container_width=True):
            changes = compare_baseline(folder, cfg["baseline_path"], cfg["ignored_directories"], cfg["max_file_size_mb"])
            total = sum(len(items) for items in changes.values())
            for kind, paths in changes.items():
                for path in paths:
                    alert = rules.evaluate_file(kind, path); store.add_event(alert.category, alert.severity, alert.title, alert.details, "baseline")
            (st.warning if total else st.success)(f"Integrity check found {total} change(s)." if total else "Integrity check passed: no changes found.")
    with f3:
        if st.button("Start live file watcher", disabled=not valid_folder or st.session_state.observer is not None, use_container_width=True):
            st.session_state.observer = start(folder, store, rules); st.success("Live file monitoring started.")
    st.caption("The live watcher reports changes as they happen. The integrity check compares the folder against the saved SHA-256 baseline.")

with tab_alerts:
    st.subheader("Security Alerts and Events")
    a1, a2 = st.columns(2)
    with a1: severity = st.selectbox("Severity filter", ["ALL", "LOW", "MEDIUM", "HIGH"])
    with a2: ack_filter = st.selectbox("Acknowledgement filter", ["ALL", "Unacknowledged", "Acknowledged"])
    records = store.event_records(200, severity, ack_filter)
    counts = {level: sum(1 for row in records if row[3] == level) for level in ("LOW", "MEDIUM", "HIGH")}
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Displayed events", len(records)); m2.metric("Low", counts["LOW"]); m3.metric("Medium", counts["MEDIUM"]); m4.metric("High", counts["HIGH"])
    alert_columns = ["Event ID", "Timestamp", "Category", "Severity", "Title", "Details", "Source", "Acknowledged"]
    alert_rows = [dict(zip(alert_columns, row)) for row in records]
    st.dataframe(alert_rows, width="stretch", hide_index=True)
    e1, e2, e3 = st.columns(3)
    with e1:
        selected_id = st.number_input("Event ID to acknowledge", min_value=0, step=1, value=0)
        if st.button("Acknowledge event", disabled=selected_id == 0):
            store.acknowledge_event(selected_id); st.success(f"Event {selected_id} acknowledged.")
    with e2:
        export = io.StringIO(); writer = csv.writer(export); writer.writerow(alert_columns); writer.writerows(records)
        st.download_button("Export displayed alerts (CSV)", export.getvalue(), "mini_hids_alerts.csv", "text/csv")
    with e3:
        confirm = st.checkbox("Confirm clearing all alerts")
        if st.button("Clear all alerts", disabled=not confirm):
            store.clear_events(); st.success("All alerts cleared."); st.rerun()

with tab_status:
    st.subheader("System Status")
    s1, s2, s3 = st.columns(3)
    s1.metric("Database", "Ready" if Path(cfg["database_path"]).exists() else "Not created")
    s2.metric("Baseline", "Ready" if Path(cfg["baseline_path"]).exists() else "Not created")
    s3.metric("Recent events", len(store.event_records(200)))
    st.write("Database path:", cfg["database_path"])
    st.write("Baseline path:", cfg["baseline_path"])
