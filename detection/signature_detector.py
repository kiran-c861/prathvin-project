import json
import os
import re
from utils.logger import setup_logger

logger = setup_logger(__name__)
SIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'signatures.json')


class SignatureDetector:
    def __init__(self):
        self.sigs = self._load()

    def _load(self):
        try:
            with open(SIG_PATH) as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Signature load error: {e}")
            return {}

    def analyze(self, event):
        t = event.get('type', '')
        if t == 'network':      return self._net(event)
        if t == 'process':     return self._proc(event)
        if t == 'event_log':   return self._evtlog(event)
        if t == 'filesystem':  return self._fs(event)
        return None

    def _hit(self, threat_type, severity, confidence, description, recommendation):
        return {
            'detected': True, 'method': 'signature',
            'threat_type': threat_type, 'severity': severity,
            'confidence': confidence, 'description': description,
            'recommendation': recommendation
        }

    def _net(self, event):
        port = str(event.get('remote_port', ''))
        for s in self.sigs.get('network', []):
            if s['pattern'] in port:
                return self._hit(s['threat_type'], s['severity'], 90, s['description'],
                                 f"Block IP {event.get('remote_ip','?')} and terminate connection immediately")
        if event.get('subtype') == 'port_scan':
            return self._hit('port_scan', 'Medium', 80, event.get('description','Port scan detected'),
                             'Block source IP in Windows Firewall. Review firewall rules.')
        return None

    def _proc(self, event):
        name = event.get('name', '').lower()
        for s in self.sigs.get('process', []):
            if s['pattern'].lower() in name:
                return self._hit(s['threat_type'], s['severity'], 95, s['description'],
                                 f"Terminate process {event.get('name')} (PID:{event.get('pid')}) immediately")
        if event.get('subtype') == 'suspicious_spawn':
            return self._hit('code_execution', 'High', 75,
                             event.get('description', 'Suspicious process spawn detected'),
                             'Investigate parent process. Possible macro-based attack or exploit.')
        if event.get('subtype') == 'high_cpu':
            return self._hit('cryptominer', 'Medium', 60,
                             event.get('description', 'High CPU usage'),
                             'Investigate the process. Could be a cryptominer.')
        return None

    def _evtlog(self, event):
        eid = event.get('event_id', 0)
        for s in self.sigs.get('event_log', []):
            if s['event_id'] == eid:
                return self._hit(s['threat_type'], s['severity'], 85, s['description'],
                                 'Review Windows Event Logs and investigate the source immediately')
        subtype = event.get('subtype', '')
        sev_map = {
            'brute_force': 'High', 'privilege_escalation': 'High',
            'persistence': 'Medium', 'defense_evasion': 'Critical',
            'credential_theft': 'High'
        }
        if subtype in sev_map:
            return self._hit(subtype, sev_map[subtype], 75,
                             event.get('description', ''),
                             'Investigate Windows Event Logs for full audit trail')
        return None

    def _fs(self, event):
        path = event.get('path', '')
        for s in self.sigs.get('filesystem', []):
            if re.search(s['pattern'], path, re.IGNORECASE):
                return self._hit(s['threat_type'], s['severity'], 95, s['description'],
                                 'Isolate system immediately and run malware scan')
        sub = event.get('subtype', '')
        if sub == 'mass_file_modification':
            return self._hit('ransomware', 'Critical', 80, event.get('description', ''),
                             'DISCONNECT FROM NETWORK NOW. Do not reboot. Preserve encrypted files.')
        if sub == 'suspicious_file_created':
            return self._hit('malware_dropper', 'High', 70, event.get('description', ''),
                             'Quarantine the file and scan with antivirus immediately')
        if sub == 'critical_file_modified':
            return self._hit('rootkit', 'Critical', 85, event.get('description', ''),
                             'System integrity compromised. Re-image the system from clean backup.')
        return None
