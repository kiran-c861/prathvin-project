import os
import shutil
import json
from datetime import datetime
from utils.logger import setup_logger

logger = setup_logger(__name__)
QUARANTINE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'quarantine')
os.makedirs(QUARANTINE_DIR, exist_ok=True)
LOG_FILE = os.path.join(QUARANTINE_DIR, 'quarantine_log.json')


class FileQuarantine:
    def __init__(self):
        self._log = self._load_log()

    def _load_log(self):
        try:
            if os.path.exists(LOG_FILE):
                with open(LOG_FILE, 'r') as f:
                    return json.load(f)
        except Exception:
            pass
        return []

    def _save_log(self):
        try:
            with open(LOG_FILE, 'w') as f:
                json.dump(self._log, f, indent=2)
        except Exception as e:
            logger.error(f"Quarantine log save error: {e}")

    def quarantine(self, file_path):
        try:
            if not os.path.exists(file_path):
                return False, 'File not found'
            fname = os.path.basename(file_path)
            dest = os.path.join(QUARANTINE_DIR, f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{fname}")
            shutil.move(file_path, dest)
            entry = {
                'id': len(self._log) + 1,
                'original': file_path,
                'quarantine': dest,
                'timestamp': datetime.now().isoformat(),
                'restored': False
            }
            self._log.append(entry)
            self._save_log()
            logger.info(f"Quarantined: {file_path} → {dest}")
            return True, dest
        except Exception as e:
            logger.error(f"Quarantine failed for {file_path}: {e}")
            return False, str(e)

    def restore(self, entry_id):
        for entry in self._log:
            if entry['id'] == entry_id and not entry['restored']:
                try:
                    shutil.move(entry['quarantine'], entry['original'])
                    entry['restored'] = True
                    self._save_log()
                    return True
                except Exception as e:
                    logger.error(f"Restore failed: {e}")
                    return False
        return False

    def get_quarantined(self):
        return [e for e in self._log if not e['restored']]
