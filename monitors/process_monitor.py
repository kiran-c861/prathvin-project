import threading
import time
import psutil
from datetime import datetime
from utils.logger import setup_logger

logger = setup_logger(__name__)

SUSPICIOUS_NAMES = {
    'mimikatz', 'pwdump', 'fgdump', 'gsecdump', 'wce', 'lazagne',
    'netcat', 'nc.exe', 'ncat', 'nmap', 'meterpreter', 'cobaltstrike',
    'empire', 'psexec', 'wmiexec', 'procdump', 'volatility', 'metasploit'
}
SUSPICIOUS_SPAWN = {
    'winword.exe': {'cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe'},
    'excel.exe':   {'cmd.exe', 'powershell.exe', 'wscript.exe'},
    'outlook.exe': {'cmd.exe', 'powershell.exe'},
    'iexplore.exe':{'cmd.exe', 'powershell.exe'},
    'chrome.exe':  {'cmd.exe', 'powershell.exe'},
}


class ProcessMonitor(threading.Thread):
    def __init__(self, event_callback):
        super().__init__(daemon=True)
        self.event_callback = event_callback
        self._running = False
        self._prev_pids = set()

    def run(self):
        self._running = True
        self._prev_pids = set(psutil.pids())
        logger.info("Process monitor started")
        while self._running:
            try:
                self._check_processes()
            except Exception as e:
                logger.error(f"Process monitor error: {e}")
            time.sleep(3)

    def stop(self):
        self._running = False

    def _check_processes(self):
        current_pids = set()
        for proc in psutil.process_iter(['pid', 'name', 'ppid', 'cpu_percent', 'exe']):
            try:
                info = proc.info
                pid = info['pid']
                current_pids.add(pid)
                name = (info['name'] or '').lower()

                # Suspicious name check
                for sus in SUSPICIOUS_NAMES:
                    if sus in name:
                        self.event_callback({
                            'type': 'process', 'subtype': 'suspicious_name',
                            'pid': pid, 'name': info['name'],
                            'exe': info.get('exe', ''),
                            'timestamp': datetime.now().isoformat(),
                            'description': f'Suspicious process: {info["name"]} (PID:{pid})'
                        })

                # New process - parent-child check
                if pid not in self._prev_pids:
                    try:
                        parent = psutil.Process(info['ppid'])
                        pname = parent.name().lower()
                        for sus_parent, sus_children in SUSPICIOUS_SPAWN.items():
                            if sus_parent in pname and name in sus_children:
                                self.event_callback({
                                    'type': 'process', 'subtype': 'suspicious_spawn',
                                    'pid': pid, 'name': info['name'],
                                    'parent_name': parent.name(), 'parent_pid': info['ppid'],
                                    'timestamp': datetime.now().isoformat(),
                                    'description': f'Suspicious spawn: {parent.name()} → {info["name"]} (possible exploit)'
                                })
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                # High CPU (possible miner)
                cpu = info.get('cpu_percent') or 0
                if cpu > 90:
                    self.event_callback({
                        'type': 'process', 'subtype': 'high_cpu',
                        'pid': pid, 'name': info['name'], 'cpu_percent': cpu,
                        'timestamp': datetime.now().isoformat(),
                        'description': f'{info["name"]} (PID:{pid}) using {cpu:.1f}% CPU — possible cryptominer'
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
        self._prev_pids = current_pids

    def get_process_list(self):
        procs = []
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'status', 'username']):
            try:
                info = proc.info
                name_lower = (info['name'] or '').lower()
                procs.append({
                    'pid': info['pid'],
                    'name': info['name'] or '',
                    'cpu':  round(info.get('cpu_percent') or 0, 1),
                    'mem':  round(info.get('memory_percent') or 0, 1),
                    'status': info.get('status', ''),
                    'user': info.get('username', ''),
                    'suspicious': any(s in name_lower for s in SUSPICIOUS_NAMES)
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return sorted(procs, key=lambda x: x['cpu'], reverse=True)
