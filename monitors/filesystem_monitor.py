import os
import time
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from utils.logger import setup_logger

logger = setup_logger(__name__)

MONITORED_DIRS = [
    os.path.expandvars('%TEMP%'),
    os.path.expandvars('%TMP%'),
    os.path.expandvars('%APPDATA%'),
]
SUSPICIOUS_EXTS = {'.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.scr', '.hta', '.pif'}
CRITICAL_PATHS = [
    os.path.expandvars('%SystemRoot%\\System32\\drivers'),
    os.path.expandvars('%SystemRoot%\\System32\\config'),
]


class ThreatHandler(FileSystemEventHandler):
    def __init__(self, callback):
        self.callback = callback
        self._change_counts = {}

    def on_created(self, event):
        if event.is_directory:
            return
        path = event.src_path
        _, ext = os.path.splitext(path)
        if ext.lower() in SUSPICIOUS_EXTS:
            self.callback({
                'type': 'filesystem', 'subtype': 'suspicious_file_created',
                'path': path, 'extension': ext,
                'timestamp': datetime.now().isoformat(),
                'description': f'Executable created in monitored dir: {os.path.basename(path)}'
            })

    def on_modified(self, event):
        if event.is_directory:
            return
        path = event.src_path
        d = os.path.dirname(path)
        self._change_counts[d] = self._change_counts.get(d, 0) + 1
        if self._change_counts[d] > 50:
            self.callback({
                'type': 'filesystem', 'subtype': 'mass_file_modification',
                'path': d, 'count': self._change_counts[d],
                'timestamp': datetime.now().isoformat(),
                'description': f'Mass file modification in {d} ({self._change_counts[d]} ops) — possible ransomware'
            })
            self._change_counts[d] = 0

        for cp in CRITICAL_PATHS:
            if path.startswith(cp):
                self.callback({
                    'type': 'filesystem', 'subtype': 'critical_file_modified',
                    'path': path,
                    'timestamp': datetime.now().isoformat(),
                    'description': f'Critical system file modified: {path}'
                })


class FileSystemMonitor:
    def __init__(self, event_callback):
        self._callback = event_callback
        self._observer = None

    def start(self):
        self._observer = Observer()
        handler = ThreatHandler(self._callback)
        for d in MONITORED_DIRS:
            if os.path.exists(d):
                try:
                    self._observer.schedule(handler, d, recursive=False)
                    logger.info(f"Watching: {d}")
                except Exception as e:
                    logger.warning(f"Cannot watch {d}: {e}")
        self._observer.start()
        logger.info("Filesystem monitor started")

    def stop(self):
        if self._observer:
            self._observer.stop()
            self._observer.join()
