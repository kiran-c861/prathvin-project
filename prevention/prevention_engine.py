from prevention.network_blocker import NetworkBlocker
from prevention.process_killer import ProcessKiller
from prevention.file_quarantine import FileQuarantine
from prevention.account_protector import AccountProtector
from storage.database import Database
from utils.logger import setup_logger

logger = setup_logger(__name__)


class PreventionEngine:
    """
    Coordinates all preventive actions.
    auto_mode=True  → fires automatically on High/Critical threats
    auto_mode=False → queues action for manual approval (UI confirmation)
    """

    def __init__(self, auto_mode=False):
        self.auto_mode = auto_mode
        self._blocker  = NetworkBlocker()
        self._killer   = ProcessKiller()
        self._quarantine = FileQuarantine()
        self._accounts = AccountProtector()
        self._db = Database.get_instance()
        self._pending = []   # pending manual actions

    def handle_threat(self, threat, threat_id):
        """Route threat to appropriate prevention actions."""
        if threat['severity'] not in ('High', 'Critical'):
            return

        raw = threat.get('raw_event', {})
        t_type = threat.get('threat_type', '')
        actions = []

        # IP-based actions
        remote_ip = raw.get('remote_ip') or raw.get('source_ip')
        if remote_ip and t_type in ('port_scan', 'malware_c2', 'c2_communication',
                                    'suspicious_port', 'ransomware_exfil', 'intrusion_chain'):
            actions.append(('block_ip', remote_ip, threat_id))

        # Process-based actions
        pid = raw.get('pid')
        pname = raw.get('name', '')
        if pid and t_type in ('malware', 'malware_c2', 'backdoor', 'credential_theft',
                               'c2_communication', 'cryptominer'):
            actions.append(('kill_process', f"{pid}|{pname}", threat_id))

        # File-based actions
        path = raw.get('path')
        if path and t_type in ('ransomware', 'malware_dropper', 'rootkit'):
            actions.append(('quarantine_file', path, threat_id))

        # Account-based actions (brute force)
        if t_type in ('brute_force', 'intrusion_chain') and t_type == 'brute_force':
            actions.append(('lock_account', raw.get('source', 'Unknown'), threat_id))

        if self.auto_mode:
            for act in actions:
                self._execute(*act, automated=True)
        else:
            self._pending.extend(actions)

    def _execute(self, action_type, target, threat_id, automated=False):
        outcome = 'failed'
        try:
            if action_type == 'block_ip':
                ok, _ = (self._blocker.block_ip(target), None) if True else (False, None)
                ok = self._blocker.block_ip(target)
                outcome = 'blocked' if ok else 'failed'

            elif action_type == 'kill_process':
                pid_str, name = target.split('|') if '|' in target else (target, '')
                ok, _ = self._killer.kill(int(pid_str), name)
                outcome = 'killed' if ok else 'failed'

            elif action_type == 'quarantine_file':
                ok, msg = self._quarantine.quarantine(target)
                outcome = f'quarantined → {msg}' if ok else f'failed: {msg}'

            elif action_type == 'lock_account':
                ok, msg = self._accounts.lock_account(target)
                outcome = 'locked' if ok else f'failed: {msg}'

        except Exception as e:
            outcome = f'error: {e}'
            logger.error(f"Prevention action {action_type} on {target} failed: {e}")

        self._db.insert_prevention_action(threat_id, action_type, target, outcome, automated)
        logger.info(f"Prevention: {action_type} | {target} | {outcome} | auto={automated}")

    def approve_action(self, idx):
        if 0 <= idx < len(self._pending):
            act = self._pending.pop(idx)
            self._execute(*act, automated=False)

    def reject_action(self, idx):
        if 0 <= idx < len(self._pending):
            self._pending.pop(idx)

    def get_pending(self):
        return list(self._pending)

    @property
    def blocker(self):  return self._blocker
    @property
    def quarantine(self): return self._quarantine
    @property
    def accounts(self): return self._accounts
