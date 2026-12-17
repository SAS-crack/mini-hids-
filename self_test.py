from pathlib import Path
from hids.config import load_config
from hids.storage import Store
from hids.alerts import RuleEngine
from hids.file_monitor import sha256_file
assert Path("config.json").exists(); assert load_config()["database_path"]
assert Store(load_config()["database_path"]); assert RuleEngine(); assert callable(sha256_file)
print("Mini-HIDS self-test passed.")

