import time
from collections import defaultdict, deque
from datetime import datetime
from utils.logger import setup_logger

logger = setup_logger(__name__)
WINDOW = 300   # 5-minute analysis window
TRAIN_TIME = 120  # 2 minutes of training


class BehavioralAnalyzer:
    """
    Multi-stage attack kill-chain detector + novel sequence detector for zero-day.
    Chains events across monitor types to find complex patterns.
    """

    def __init__(self, event_callback):
        self.event_callback = event_callback
        self._events = defaultdict(lambda: deque(maxlen=100))
        self._known_seqs = set()
        self._training = True
        self._t0 = time.time()

    def analyze(self, event):
        etype = event.get('type', '')
        now = time.time()
        self._events[etype].append({'e': event, 't': now})

        # Training phase: learn normal sequences
        if self._training:
            seq = self._seq_fingerprint()
            self._known_seqs.add(seq)
            if now - self._t0 > TRAIN_TIME:
                self._training = False
                logger.info(f"Behavioral analyzer trained with {len(self._known_seqs)} normal sequences")
            return None

        # Check kill chains
        result = self._kill_chains()
        if result:
            return result

        # Check novel sequence (zero-day behavioral)
        return self._novel_sequence()

    def _recent(self, etype, subtype=None):
        now = time.time()
        items = [x for x in self._events.get(etype, []) if now - x['t'] < WINDOW]
        if subtype:
            items = [x for x in items if x['e'].get('subtype') == subtype]
        return items

    def _seq_fingerprint(self):
        all_evts = []
        for etype, items in self._events.items():
            for x in list(items)[-3:]:
                all_evts.append((x['t'], etype, x['e'].get('subtype', '')))
        all_evts.sort()
        return tuple((a[1], a[2]) for a in all_evts[-5:])

    def _kill_chains(self):
        # Pattern 1: Brute force → new process → outbound (Intrusion chain)
        failed = self._recent('event_log', 'brute_force')
        new_procs = self._recent('process')
        new_conns = self._recent('network', 'new_connection')
        if len(failed) >= 3 and new_procs and new_conns:
            return self._alert('intrusion_chain', 'Critical', 88,
                               f'Multi-stage intrusion: {len(failed)} failed logins → new process → outbound connection',
                               'Lock accounts, terminate suspicious processes, block source IPs NOW')

        # Pattern 2: Suspicious process → outbound connection (C2 communication)
        sus_procs = self._recent('process', 'suspicious_name') + self._recent('process', 'suspicious_spawn')
        if sus_procs and new_conns:
            return self._alert('c2_communication', 'Critical', 88,
                               'C2 pattern: Suspicious process followed by outbound network connection',
                               'Block outbound connection, kill process, check persistence mechanisms')

        # Pattern 3: Mass file mod + network (Ransomware + exfiltration)
        mass_mods = self._recent('filesystem', 'mass_file_modification')
        if mass_mods and new_conns:
            return self._alert('ransomware_exfil', 'Critical', 92,
                               'Ransomware + exfil: mass file encryption with active network connection',
                               'DISCONNECT FROM NETWORK IMMEDIATELY. Do not reboot. Preserve evidence.')

        # Pattern 4: Privilege escalation + new service (Persistence setup)
        priv_esc = self._recent('event_log', 'privilege_escalation')
        persistence = self._recent('event_log', 'persistence')
        if priv_esc and persistence:
            return self._alert('apt_persistence', 'High', 80,
                               'APT pattern: Privilege escalation followed by persistence mechanism installation',
                               'Review installed services, scheduled tasks, and registry run keys')

        return None

    def _novel_sequence(self):
        seq = self._seq_fingerprint()
        if len(seq) >= 3 and seq not in self._known_seqs:
            self._known_seqs.add(seq)
            return self._alert('zero_day_behavioral', 'Medium', 55,
                               'Novel event sequence detected — not seen in behavioral baseline. Possible zero-day.',
                               'Monitor closely. Gather more evidence before acting. Consider isolating system.')
        return None

    @staticmethod
    def _alert(threat_type, severity, confidence, description, recommendation):
        return {
            'detected': True, 'method': 'behavioral',
            'threat_type': threat_type, 'severity': severity,
            'confidence': confidence, 'description': description,
            'recommendation': recommendation
        }
