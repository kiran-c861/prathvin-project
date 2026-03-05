"""
AI Threat Detection System — main.py
Entry point. Starts all monitors, runs the detection engine loop,
and hosts the PyQt6 system-tray desktop application.
"""

import sys
import os
import queue
import threading
import time

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PyQt6.QtWidgets import QApplication, QSystemTrayIcon, QMenu
from PyQt6.QtGui import QIcon, QPixmap, QPainter, QColor, QFont, QAction
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QObject

from storage.database import Database
from monitors.network_monitor import NetworkMonitor
from monitors.process_monitor import ProcessMonitor
from monitors.event_log_monitor import EventLogMonitor
from monitors.filesystem_monitor import FileSystemMonitor
from detection.signature_detector import SignatureDetector
from detection.anomaly_detector import AnomalyDetector
from detection.behavioral_analyzer import BehavioralAnalyzer
from detection.threat_scorer import ThreatScorer
from prevention.prevention_engine import PreventionEngine
from alerts.notifier import Notifier
from ui.main_window import MainWindow
from utils.logger import setup_logger

logger = setup_logger('main')
EVENT_QUEUE = queue.Queue(maxsize=2000)


# ─── Engine Worker Thread ─────────────────────────────────────────────────────
class EngineWorker(QThread):
    """
    Reads events from EVENT_QUEUE, runs them through all 3 detectors,
    scores them, saves to DB, triggers prevention, and notifies the UI.
    """
    def __init__(self, window, prevention_engine, anomaly_detector):
        super().__init__()
        self.window    = window
        self.engine    = prevention_engine
        self.anomaly   = anomaly_detector
        self.sig_det   = SignatureDetector()
        self.beh_det   = BehavioralAnalyzer(self._dummy)
        self.scorer    = ThreatScorer()
        self.db        = Database.get_instance()
        self._running  = True

    def _dummy(self, _):
        pass  # behavioral analyzer has its own callback; we read its return value directly

    def run(self):
        logger.info("Detection engine worker started")
        while self._running:
            try:
                event = EVENT_QUEUE.get(timeout=1)
                self._process(event)
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Engine error: {e}")

    def _process(self, event):
        sig_r = self.sig_det.analyze(event)
        beh_r = self.beh_det.analyze(event)
        anm_r = None

        # Anomaly events from the anomaly detector come as events themselves
        if event.get('type') == 'anomaly':
            anm_r = {
                'detected': True, 'method': 'ml_anomaly',
                'threat_type': 'behavioral_anomaly',
                'severity': 'High' if event.get('confidence', 0) > 70 else 'Medium',
                'confidence': event.get('confidence', 60),
                'description': event.get('description', ''),
                'recommendation': 'Monitor system closely. Investigate recent changes. Possible zero-day threat.'
            }

        threat = self.scorer.score(event, sig_r, beh_r, anm_r)
        if not threat:
            return

        # Persist to DB
        tid = self.db.insert_threat(
            threat['threat_type'], threat['severity'], threat['confidence'],
            threat['source'], threat['description'], threat['recommendation'],
            str(event)
        )

        # Prevention
        threat['raw_event'] = event
        self.engine.handle_threat(threat, tid)

        # Update UI (thread-safe via signal)
        self.window.push_threat(threat)

    def stop(self):
        self._running = False


# ─── Tray Icon Builder ────────────────────────────────────────────────────────
def make_tray_icon():
    """Generate a programmetic shield icon (no external file needed)."""
    px = QPixmap(64, 64)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    # Shield background
    p.setBrush(QColor('#0a0e1a'))
    p.setPen(QColor('#00d4ff'))
    p.drawRoundedRect(4, 4, 56, 56, 8, 8)
    # Shield symbol
    p.setPen(QColor('#00d4ff'))
    p.setFont(QFont('Segoe UI', 30, QFont.Weight.Bold))
    p.drawText(px.rect(), Qt.AlignmentFlag.AlignCenter, "🛡")
    p.end()
    return QIcon(px)


# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    app = QApplication(sys.argv)
    app.setApplicationName("AI Threat Detection System")
    app.setQuitOnLastWindowClosed(False)   # Stay alive in tray after close

    db = Database.get_instance()
    logger.info("Database initialized")

    # ── Event callback: any monitor calls this to enqueue events
    def on_event(event):
        try:
            EVENT_QUEUE.put_nowait(event)
        except queue.Full:
            pass  # Drop if overloaded

    # ── Start Monitors ────────────────────────────────────────────────────────
    net_monitor  = NetworkMonitor(on_event)
    proc_monitor = ProcessMonitor(on_event)
    evt_monitor  = EventLogMonitor(on_event)
    fs_monitor   = FileSystemMonitor(on_event)
    anm_detector = AnomalyDetector(on_event)   # ML anomaly detector (also feeds queue)

    net_monitor.start()
    proc_monitor.start()
    evt_monitor.start()
    fs_monitor.start()
    anm_detector.start()
    logger.info("All monitors started")

    # ── Prevention Engine ──────────────────────────────────────────────────────
    prevent_engine = PreventionEngine(auto_mode=False)

    # ── Main Window ───────────────────────────────────────────────────────────
    monitors = {'network': net_monitor, 'process': proc_monitor}
    window = MainWindow(monitors, prevent_engine, anm_detector)

    # ── System Tray ───────────────────────────────────────────────────────────
    tray_icon = make_tray_icon()
    tray = QSystemTrayIcon(tray_icon, app)
    tray.setToolTip("AI Threat Detection System — Running")

    tray_menu = QMenu()
    act_show  = QAction("🖥️  Open Dashboard", app)
    act_quit  = QAction("❌  Quit", app)
    act_show.triggered.connect(window.show)
    act_quit.triggered.connect(lambda: _shutdown(app, [net_monitor, proc_monitor, evt_monitor, anm_detector], fs_monitor, engine_worker))
    tray_menu.addAction(act_show)
    tray_menu.addSeparator()
    tray_menu.addAction(act_quit)
    tray.setContextMenu(tray_menu)
    tray.activated.connect(lambda reason: window.show() if reason == QSystemTrayIcon.ActivationReason.DoubleClick else None)
    tray.show()

    # ── Notifier ──────────────────────────────────────────────────────────────
    notifier = Notifier(tray)

    # Patch window to also fire desktop notifications
    original_push = window.push_threat
    def push_with_notif(threat):
        notifier.notify(threat)
        original_push(threat)
    window.push_threat = push_with_notif

    # ── Detection Engine Worker ───────────────────────────────────────────────
    engine_worker = EngineWorker(window, prevent_engine, anm_detector)
    engine_worker.start()

    # ── Show window (or start minimized) ─────────────────────────────────────
    if '--minimized' not in sys.argv:
        window.show()
        tray.showMessage(
            "🛡️ AI Threat Detection System",
            "Monitoring started. System tray is active.\nDouble-click tray icon to open dashboard.",
            QSystemTrayIcon.MessageIcon.Information, 4000
        )

    logger.info("Application started successfully")
    exit_code = app.exec()

    # Cleanup
    engine_worker.stop()
    engine_worker.wait()
    sys.exit(exit_code)


def _shutdown(app, thread_monitors, fs_monitor, engine_worker):
    logger.info("Shutting down...")
    engine_worker.stop()
    for m in thread_monitors:
        m.stop()
    try:
        fs_monitor.stop()
    except Exception:
        pass
    app.quit()


if __name__ == '__main__':
    main()
