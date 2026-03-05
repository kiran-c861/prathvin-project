from PyQt6.QtWidgets import QSystemTrayIcon
from PyQt6.QtCore import QTimer
from utils.logger import setup_logger

logger = setup_logger(__name__)


class Notifier:
    def __init__(self, tray_icon: QSystemTrayIcon):
        self._tray = tray_icon
        self._queue = []
        self._timer = QTimer()
        self._timer.timeout.connect(self._flush)
        self._timer.start(1000)

    def notify(self, threat):
        severity = threat.get('severity', 'Low')
        if severity not in ('High', 'Critical'):
            return
        title = f"🚨 {severity} Threat Detected"
        msg   = f"{threat.get('threat_type','').replace('_',' ').title()}\n{threat.get('description','')[:120]}"
        self._queue.append((title, msg))

    def _flush(self):
        if self._queue and self._tray.isVisible():
            title, msg = self._queue.pop(0)
            self._tray.showMessage(title, msg, QSystemTrayIcon.MessageIcon.Warning, 6000)
