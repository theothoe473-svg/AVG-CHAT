import os
import json
import shutil
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from threading import RLock

DATA_DIR = Path(os.environ.get("AVG_DATA_DIR", "."))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DATA_FILE = DATA_DIR / "avg_chat_data2.json"
BACKUP_DIR = DATA_DIR / "backups"
BACKUP_DIR.mkdir(parents=True, exist_ok=True)

storage_lock = RLock()


def load_data():
    with storage_lock:
        if not DATA_FILE.exists():
            return {}

        with DATA_FILE.open("r", encoding="utf-8") as file:
            return json.load(file)


def backup_data():
    with storage_lock:
        if not DATA_FILE.exists():
            return

        timestamp = datetime.now(timezone.utc).strftime(
            "%Y-%m-%d_%H-%M-%S_%f"
        )

        backup_file = BACKUP_DIR / (
            f"avg_chat_backup_{timestamp}.json"
        )

        shutil.copy2(DATA_FILE, backup_file)


def save_data(data):
    with storage_lock:
        temp_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=DATA_DIR,
                delete=False
            ) as file:
                temp_path = Path(file.name)
                json.dump(data, file, indent=2)
                file.flush()
                os.fsync(file.fileno())

            os.replace(temp_path, DATA_FILE)
            temp_path = None

            backup_data()

        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)