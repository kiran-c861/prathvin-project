import threading
import time
from datetime import datetime
from utils.logger import setup_logger

logger = setup_logger(__name__)

THREAT_EVENTS = {
    4625: ('Failed login attempt', 'brute_force', 'Medium'),
    4648: ('Explicit credential logon', 'credential_theft', 'Medium'),
    4672: ('Special privileges assigned', 'privilege_escalation', 'High'),
    4697: ('Service installed', 'persistence', 'High'),
    4698: ('Scheduled task created', 'persistence', 'Medium'),
    4720: ('User account created', 'account_manipulation', 'Medium'),
    4732: ('User added to privileged group', 'privilege_escalation', 'High'),
    4740: ('Account locked out', 'brute_force', 'Medium'),
    7045: ('New service installed', 'persistence', 'High'),
    1102: ('Security audit log cleared', 'defense_evasion', 'Critical'),
    4104: ('PowerShell script executed', 'execution', 'Medium'),
}


class EventLogMonitor(threading.Thread):
    def __init__(self, event_callback):
        super().__init__(daemon=True)
        self.event_callback = event_callback
        self._running = False
        self._failed_counts = {}
        self._seen_records = set()

    def run(self):
        self._running = True
        logger.info("Event log monitor started")
        while self._running:
            try:
                self._check_logs()
            except Exception as e:
                logger.error(f"Event log monitor error: {e}")
            time.sleep(5)

    def stop(self):
        self._running = False

    def _check_logs(self):
        try:
            import win32evtlog
            for log_name in ['Security', 'System', 'Application']:
                try:
                    hand = win32evtlog.OpenEventLog(None, log_name)
                    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
                    events = win32evtlog.ReadEventLog(hand, flags, 0)
                    win32evtlog.CloseEventLog(hand)

                    if not events:
                        continue

                    for event in events[:15]:
                        eid = event.EventID & 0xFFFF
                        rec_id = (log_name, event.RecordNumber)

                        if rec_id in self._seen_records or eid not in THREAT_EVENTS:
                            continue
                        self._seen_records.add(rec_id)

                        # Limit seen records cache size
                        if len(self._seen_records) > 5000:
                            self._seen_records = set(list(self._seen_records)[-2000:])

                        desc, threat_type, sev = THREAT_EVENTS[eid]

                        # Escalate brute force on repeated failures
                        if eid == 4625:
                            now = time.time()
                            self._failed_counts.setdefault('4625', [])
                            self._failed_counts['4625'].append(now)
                            self._failed_counts['4625'] = [t for t in self._failed_counts['4625'] if now - t < 300]
                            if len(self._failed_counts['4625']) >= 5:
                                sev = 'High'
                                desc = f'Brute force: {len(self._failed_counts["4625"])} failed logins in 5 min'

                        self.event_callback({
                            'type': 'event_log', 'subtype': threat_type,
                            'event_id': eid, 'log_name': log_name,
                            'severity_hint': sev,
                            'source': str(event.SourceName),
                            'timestamp': datetime.now().isoformat(),
                            'description': f'[{log_name}] Event {eid}: {desc}'
                        })
                except Exception as e:
                    logger.debug(f"Log {log_name} read error: {e}")
        except ImportError:
            logger.warning("pywin32 not available — event log monitoring disabled")
