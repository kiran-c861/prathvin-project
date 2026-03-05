import os
import sys
import threading
import queue
from datetime import datetime

from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QTabWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QFrame, QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QCheckBox, QGroupBox, QSplitter, QStatusBar,
    QMessageBox, QProgressBar, QSystemTrayIcon
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QThread, QObject
from PyQt6.QtGui import QColor, QFont, QIcon
import matplotlib
matplotlib.use('QtAgg')
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import psutil

from storage.database import Database

SEV_COLORS = {
    'Critical': '#ff2244',
    'High':     '#ff8800',
    'Medium':   '#ffcc00',
    'Low':      '#0088ff',
}

# ─── Signals helper ──────────────────────────────────────────────────────────
class Signals(QObject):
    new_threat = pyqtSignal(dict)


# ─── Stat Card ───────────────────────────────────────────────────────────────
class StatCard(QFrame):
    def __init__(self, title, value, color, parent=None):
        super().__init__(parent)
        self.setObjectName('card')
        self.setMinimumWidth(120)
        lo = QVBoxLayout(self)
        lo.setContentsMargins(14, 12, 14, 12)
        self.val_lbl = QLabel(str(value))
        self.val_lbl.setObjectName('stat_value')
        self.val_lbl.setStyleSheet(f"color: {color}; font-size: 30px; font-weight: 700;")
        self.ttl_lbl = QLabel(title)
        self.ttl_lbl.setObjectName('stat_label')
        lo.addWidget(self.val_lbl)
        lo.addWidget(self.ttl_lbl)
        self.setStyleSheet(f"QFrame#card {{ border-left: 4px solid {color}; }}")

    def update_value(self, v):
        self.val_lbl.setText(str(v))


# ─── Live Threat Feed Tab ─────────────────────────────────────────────────────
class ThreatFeedTab(QWidget):
    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db
        lo = QVBoxLayout(self)
        lo.setContentsMargins(10, 10, 10, 10)

        # Header row
        hdr = QHBoxLayout()
        lbl = QLabel("🚨  Live Threat Feed")
        lbl.setStyleSheet("font-size:16px; font-weight:700; color:#00d4ff;")
        hdr.addWidget(lbl)
        hdr.addStretch()
        self.lbl_count = QLabel("0 threats")
        self.lbl_count.setStyleSheet("color:#4a6a9a;")
        hdr.addWidget(self.lbl_count)
        lo.addLayout(hdr)

        # Table
        self.table = QTableWidget()
        cols = ['Time', 'Type', 'Severity', 'Confidence', 'Source', 'Description', 'Recommendation']
        self.table.setColumnCount(len(cols))
        self.table.setHorizontalHeaderLabels(cols)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setStyleSheet("QTableWidget { alternate-background-color: #0c1221; }")
        lo.addWidget(self.table)

    def add_threat(self, threat):
        row = self.table.rowCount()
        self.table.insertRow(row)
        vals = [
            datetime.now().strftime('%H:%M:%S'),
            threat.get('threat_type', '').replace('_', ' ').title(),
            threat.get('severity', ''),
            f"{threat.get('confidence', 0):.0f}%",
            threat.get('source', ''),
            threat.get('description', ''),
            threat.get('recommendation', ''),
        ]
        sev = threat.get('severity', 'Low')
        color = QColor(SEV_COLORS.get(sev, '#c8d8f0'))
        for col, val in enumerate(vals):
            item = QTableWidgetItem(str(val))
            item.setForeground(color if col == 2 else QColor('#c8d8f0'))
            if col == 2:
                item.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
            self.table.setItem(row, col, item)

        self.table.scrollToBottom()
        self.lbl_count.setText(f"{row + 1} threats")

        # Keep table manageable
        if self.table.rowCount() > 500:
            self.table.removeRow(0)


# ─── Statistics / Charts Tab ──────────────────────────────────────────────────
class ChartsTab(QWidget):
    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db
        plt.style.use('dark_background')
        lo = QVBoxLayout(self)
        lo.setContentsMargins(10, 10, 10, 10)
        lbl = QLabel("📊  Threat Statistics")
        lbl.setStyleSheet("font-size:16px; font-weight:700; color:#00d4ff;")
        lo.addWidget(lbl)

        self.fig, self.axes = plt.subplots(1, 2, figsize=(10, 4), facecolor='#0d1220')
        self.canvas = FigureCanvasQTAgg(self.fig)
        lo.addWidget(self.canvas)

        btn = QPushButton("🔄  Refresh Charts")
        btn.clicked.connect(self.refresh)
        lo.addWidget(btn, alignment=Qt.AlignmentFlag.AlignLeft)
        self.refresh()

    def refresh(self):
        stats = self.db.get_threat_stats()
        ax1, ax2 = self.axes
        ax1.clear(); ax2.clear()
        for ax in self.axes:
            ax.set_facecolor('#0a0e1a')

        # Severity pie chart
        labels = ['Critical', 'High', 'Medium', 'Low']
        vals   = [stats.get(l, 0) for l in labels]
        colors = ['#ff2244', '#ff8800', '#ffcc00', '#0088ff']
        non_zero = [(l, v, c) for l, v, c in zip(labels, vals, colors) if v > 0]
        if non_zero:
            ls, vs, cs = zip(*non_zero)
            ax1.pie(vs, labels=ls, colors=cs, autopct='%1.0f%%',
                    textprops={'color': '#c8d8f0', 'fontsize': 10},
                    wedgeprops={'linewidth': 1.5, 'edgecolor': '#0d1220'})
        else:
            ax1.text(0.5, 0.5, 'No threats yet', ha='center', va='center',
                     color='#4a6a9a', transform=ax1.transAxes)
        ax1.set_title('Threat Severity Distribution', color='#00d4ff', fontsize=11, fontweight='bold')

        # Hourly bar chart
        hourly = self.db.get_recent_threat_counts(24)
        if hourly:
            hours = [int(r['hr']) for r in hourly]
            counts = [r['cnt'] for r in hourly]
            bars = ax2.bar(hours, counts, color='#00d4ff', alpha=0.7, width=0.8)
            for bar in bars:
                if bar.get_height() > 0:
                    ax2.text(bar.get_x() + bar.get_width() / 2., bar.get_height() + 0.1,
                             str(int(bar.get_height())), ha='center', color='#c8d8f0', fontsize=8)
        ax2.set_xlabel('Hour (24h)', color='#4a6a9a')
        ax2.set_ylabel('Threats', color='#4a6a9a')
        ax2.set_title('Threats per Hour (Last 24h)', color='#00d4ff', fontsize=11, fontweight='bold')
        ax2.tick_params(colors='#4a6a9a')
        ax2.spines[:].set_color('#1e2d4a')

        self.fig.tight_layout(pad=1.5)
        self.canvas.draw()


# ─── Network Tab ─────────────────────────────────────────────────────────────
class NetworkTab(QWidget):
    def __init__(self, net_monitor, parent=None):
        super().__init__(parent)
        self.monitor = net_monitor
        lo = QVBoxLayout(self)
        lo.setContentsMargins(10, 10, 10, 10)
        hdr = QHBoxLayout()
        lbl = QLabel("🌐  Live Network Connections")
        lbl.setStyleSheet("font-size:16px; font-weight:700; color:#00d4ff;")
        hdr.addWidget(lbl)
        hdr.addStretch()
        self.lbl_count = QLabel("0 connections")
        self.lbl_count.setStyleSheet("color:#4a6a9a;")
        hdr.addWidget(self.lbl_count)
        lo.addLayout(hdr)

        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(['PID', 'Process', 'Local', 'Remote', 'Status', 'Risk'])
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        lo.addWidget(self.table)

    def refresh(self):
        conns = self.monitor.get_current_connections() if self.monitor else []
        self.table.setRowCount(0)
        for conn in conns:
            row = self.table.rowCount()
            self.table.insertRow(row)
            items = [str(conn['pid']), conn['process'], conn['local'],
                     conn['remote'], conn['status'], conn.get('risk', '')]
            for col, val in enumerate(items):
                item = QTableWidgetItem(val)
                if conn.get('risk') and col == 4:
                    item.setForeground(QColor('#ff8800'))
                self.table.setItem(row, col, item)
        self.lbl_count.setText(f"{len(conns)} connections")


# ─── Process Tab ─────────────────────────────────────────────────────────────
class ProcessTab(QWidget):
    def __init__(self, proc_monitor, parent=None):
        super().__init__(parent)
        self.monitor = proc_monitor
        lo = QVBoxLayout(self)
        lo.setContentsMargins(10, 10, 10, 10)
        lbl = QLabel("⚙️  Running Processes")
        lbl.setStyleSheet("font-size:16px; font-weight:700; color:#00d4ff;")
        lo.addWidget(lbl)

        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(['PID', 'Name', 'CPU%', 'Mem%', 'Status', 'Risk'])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        lo.addWidget(self.table)

    def refresh(self):
        procs = self.monitor.get_process_list() if self.monitor else []
        self.table.setRowCount(0)
        for proc in procs[:100]:  # Show top 100 by CPU
            row = self.table.rowCount()
            self.table.insertRow(row)
            risk = '⚠️ SUSPICIOUS' if proc.get('suspicious') else ''
            items = [str(proc['pid']), proc['name'],
                     str(proc['cpu']), str(proc['mem']),
                     proc.get('status', ''), risk]
            for col, val in enumerate(items):
                item = QTableWidgetItem(val)
                if proc.get('suspicious'):
                    item.setForeground(QColor('#ff4444'))
                elif col == 2 and proc['cpu'] > 70:
                    item.setForeground(QColor('#ff8800'))
                self.table.setItem(row, col, item)


# ─── Prevention Tab ───────────────────────────────────────────────────────────
class PreventionTab(QWidget):
    def __init__(self, prevention_engine, db, parent=None):
        super().__init__(parent)
        self.engine = prevention_engine
        self.db = db
        lo = QVBoxLayout(self)
        lo.setContentsMargins(10, 10, 10, 10)
        lbl = QLabel("🛡️  Prevention Actions")
        lbl.setStyleSheet("font-size:16px; font-weight:700; color:#00d4ff;")
        lo.addWidget(lbl)

        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(['Time', 'Action', 'Target', 'Outcome', 'Auto', 'Reversed'])
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        lo.addWidget(self.table)

        btn = QPushButton("🔄  Refresh")
        btn.clicked.connect(self.refresh)
        lo.addWidget(btn, alignment=Qt.AlignmentFlag.AlignLeft)

    def refresh(self):
        actions = self.db.get_prevention_actions(100)
        self.table.setRowCount(0)
        for act in actions:
            row = self.table.rowCount()
            self.table.insertRow(row)
            ts = act['timestamp'][:19].replace('T', ' ')
            items = [ts, act['action_type'].replace('_', ' ').title(),
                     act['target'], act.get('outcome', ''),
                     '✅ Auto' if act.get('automated') else '👤 Manual',
                     '↩️ Yes' if act.get('reversed') else '—']
            for col, val in enumerate(items):
                item = QTableWidgetItem(str(val))
                if col == 4 and act.get('automated'):
                    item.setForeground(QColor('#00d4ff'))
                self.table.setItem(row, col, item)


# ─── Settings Tab ─────────────────────────────────────────────────────────────
class SettingsTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        from utils.auto_start import is_auto_start_enabled, enable_auto_start, disable_auto_start
        lo = QVBoxLayout(self)
        lo.setContentsMargins(20, 20, 20, 20)
        lo.setSpacing(20)
        lbl = QLabel("⚙️  Settings")
        lbl.setStyleSheet("font-size:16px; font-weight:700; color:#00d4ff;")
        lo.addWidget(lbl)

        # Auto-start
        grp = QGroupBox("Startup")
        g_lo = QVBoxLayout(grp)
        self.chk_autostart = QCheckBox("Launch on Windows startup (runs in system tray)")
        self.chk_autostart.setChecked(is_auto_start_enabled())
        self.chk_autostart.toggled.connect(
            lambda checked: enable_auto_start() if checked else disable_auto_start()
        )
        g_lo.addWidget(self.chk_autostart)
        lo.addWidget(grp)

        # Notifications
        grp2 = QGroupBox("Notifications")
        g2_lo = QVBoxLayout(grp2)
        self.chk_notif_high = QCheckBox("Show desktop alert for HIGH threats")
        self.chk_notif_critical = QCheckBox("Show desktop alert for CRITICAL threats")
        self.chk_notif_high.setChecked(True)
        self.chk_notif_critical.setChecked(True)
        g2_lo.addWidget(self.chk_notif_high)
        g2_lo.addWidget(self.chk_notif_critical)
        lo.addWidget(grp2)

        # Prevention mode
        grp3 = QGroupBox("Prevention Mode")
        g3_lo = QVBoxLayout(grp3)
        info = QLabel("Auto-mode: automatically blocks IPs, kills processes, and quarantines files on High/Critical threats.\n"
                      "Manual mode: queues actions for your approval in the Prevention tab.")
        info.setStyleSheet("color:#4a6a9a; font-size:11px;")
        info.setWordWrap(True)
        g3_lo.addWidget(info)
        self.chk_auto_prevent = QCheckBox("Enable AUTO prevention mode (recommended: off for first run)")
        self.chk_auto_prevent.setChecked(False)
        g3_lo.addWidget(self.chk_auto_prevent)
        lo.addWidget(grp3)

        lo.addStretch()


# ─── Main Window ─────────────────────────────────────────────────────────────
class MainWindow(QMainWindow):
    def __init__(self, monitors, prevention_engine, anomaly_detector):
        super().__init__()
        self.monitors = monitors
        self.engine = prevention_engine
        self.anomaly = anomaly_detector
        self.db = Database.get_instance()
        self.signals = Signals()
        self.signals.new_threat.connect(self._on_new_threat)

        self.setWindowTitle("🛡️ AI Threat Detection System")
        self.setMinimumSize(1100, 700)
        self._load_style()

        # Central widget
        central = QWidget()
        self.setCentralWidget(central)
        main_lo = QVBoxLayout(central)
        main_lo.setContentsMargins(0, 0, 0, 0)
        main_lo.setSpacing(0)

        # Header
        header = self._build_header()
        main_lo.addWidget(header)

        # Stat cards
        self.cards_widget = self._build_stat_cards()
        main_lo.addWidget(self.cards_widget)

        # Tabs
        self.tabs = QTabWidget()
        nm = self.monitors.get('network')
        pm = self.monitors.get('process')
        self.feed_tab      = ThreatFeedTab(self.db)
        self.charts_tab    = ChartsTab(self.db)
        self.net_tab       = NetworkTab(nm)
        self.proc_tab      = ProcessTab(pm)
        self.prevent_tab   = PreventionTab(self.engine, self.db)
        self.settings_tab  = SettingsTab()
        self.tabs.addTab(self.feed_tab,    "🚨 Threat Feed")
        self.tabs.addTab(self.charts_tab,  "📊 Statistics")
        self.tabs.addTab(self.net_tab,     "🌐 Network")
        self.tabs.addTab(self.proc_tab,    "⚙️ Processes")
        self.tabs.addTab(self.prevent_tab, "🛡️ Prevention")
        self.tabs.addTab(self.settings_tab,"⚙️ Settings")
        main_lo.addWidget(self.tabs)

        # Status bar
        self.status = QStatusBar()
        self.setStatusBar(self.status)
        self.lbl_status   = QLabel("● Monitoring active")
        self.lbl_status.setStyleSheet("color:#00ff88;")
        self.lbl_ml       = QLabel("ML: Training...")
        self.lbl_ml.setStyleSheet("color:#ffcc00;")
        self.lbl_sys      = QLabel()
        self.status.addWidget(self.lbl_status)
        self.status.addWidget(QLabel("  |  "))
        self.status.addWidget(self.lbl_ml)
        self.status.addPermanentWidget(self.lbl_sys)

        # Refresh timers
        self._tmr_live = QTimer(); self._tmr_live.timeout.connect(self._refresh_live); self._tmr_live.start(3000)
        self._tmr_charts = QTimer(); self._tmr_charts.timeout.connect(self._refresh_charts); self._tmr_charts.start(30000)
        self._tmr_status = QTimer(); self._tmr_status.timeout.connect(self._refresh_status); self._tmr_status.start(2000)

    def _load_style(self):
        qss_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'styles.qss')
        try:
            with open(qss_path) as f:
                self.setStyleSheet(f.read())
        except Exception:
            pass

    def _build_header(self):
        w = QFrame()
        w.setStyleSheet("background-color: #060a14; border-bottom: 1px solid #1a2540;")
        lo = QHBoxLayout(w)
        lo.setContentsMargins(20, 12, 20, 12)
        icon_lbl = QLabel("🛡️")
        icon_lbl.setStyleSheet("font-size: 28px;")
        title = QLabel("AI Threat Detection System")
        title.setObjectName('title')
        subtitle = QLabel("Real-time • Zero-Day Detection • Preventive Response")
        subtitle.setObjectName('subtitle')
        txt_lo = QVBoxLayout()
        txt_lo.addWidget(title)
        txt_lo.addWidget(subtitle)
        lo.addWidget(icon_lbl)
        lo.addSpacing(10)
        lo.addLayout(txt_lo)
        lo.addStretch()
        # System health indicators
        self.lbl_cpu = QLabel("CPU: --")
        self.lbl_mem = QLabel("MEM: --")
        for lbl in (self.lbl_cpu, self.lbl_mem):
            lbl.setStyleSheet("color:#4a6a9a; font-size:12px; padding: 0 10px;")
            lo.addWidget(lbl)
        return w

    def _build_stat_cards(self):
        w = QWidget()
        w.setStyleSheet("background-color: #080c18; border-bottom: 1px solid #1a2540;")
        lo = QHBoxLayout(w)
        lo.setContentsMargins(16, 10, 16, 10)
        lo.setSpacing(12)
        self.card_total    = StatCard("Total Threats",    0, '#00d4ff')
        self.card_critical = StatCard("Critical",         0, '#ff2244')
        self.card_high     = StatCard("High",             0, '#ff8800')
        self.card_medium   = StatCard("Medium",           0, '#ffcc00')
        self.card_low      = StatCard("Low",              0, '#0088ff')
        for card in (self.card_total, self.card_critical, self.card_high, self.card_medium, self.card_low):
            lo.addWidget(card)
        lo.addStretch()
        return w

    def push_threat(self, threat):
        """Called from the engine thread — thread-safe."""
        self.signals.new_threat.emit(threat)

    def _on_new_threat(self, threat):
        self.feed_tab.add_threat(threat)
        self._update_cards()

    def _update_cards(self):
        s = self.db.get_threat_stats()
        self.card_total.update_value(s.get('total', 0))
        self.card_critical.update_value(s.get('Critical', 0))
        self.card_high.update_value(s.get('High', 0))
        self.card_medium.update_value(s.get('Medium', 0))
        self.card_low.update_value(s.get('Low', 0))

    def _refresh_live(self):
        if self.tabs.currentIndex() == 2:
            self.net_tab.refresh()
        elif self.tabs.currentIndex() == 3:
            self.proc_tab.refresh()
        elif self.tabs.currentIndex() == 4:
            self.prevent_tab.refresh()

    def _refresh_charts(self):
        if self.tabs.currentIndex() == 1:
            self.charts_tab.refresh()

    def _refresh_status(self):
        try:
            cpu = psutil.cpu_percent()
            mem = psutil.virtual_memory().percent
            self.lbl_cpu.setText(f"CPU: {cpu:.0f}%")
            self.lbl_mem.setText(f"MEM: {mem:.0f}%")
            if self.anomaly and self.anomaly.is_trained:
                score = self.anomaly.last_score
                self.lbl_ml.setText(f"ML: Trained ({self.anomaly.baseline_samples} samples) | Score: {score:.3f}")
                self.lbl_ml.setStyleSheet("color:#00ff88;")
            else:
                samples = self.anomaly.baseline_samples if self.anomaly else 0
                self.lbl_ml.setText(f"ML: Collecting baseline... ({samples} samples)")
        except Exception:
            pass

    def closeEvent(self, event):
        event.ignore()
        self.hide()


import os
