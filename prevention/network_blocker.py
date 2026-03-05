import subprocess
from utils.logger import setup_logger

logger = setup_logger(__name__)
PREFIX = "AI_ThreatDetect_Block"


class NetworkBlocker:
    def __init__(self):
        self._blocked = set()

    def block_ip(self, ip):
        if ip in ('127.0.0.1', '::1', '0.0.0.0'):
            logger.warning(f"Refused to block loopback/zero: {ip}")
            return False
        try:
            name = f"{PREFIX}_{ip}"
            for direction in ('in', 'out'):
                subprocess.run(
                    ['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                     f'name={name}_{direction.upper()}', f'dir={direction}',
                     'action=block', f'remoteip={ip}'],
                    capture_output=True, check=True, timeout=10
                )
            self._blocked.add(ip)
            logger.info(f"Blocked IP: {ip}")
            return True
        except Exception as e:
            logger.error(f"Failed to block {ip}: {e}")
            return False

    def unblock_ip(self, ip):
        try:
            name = f"{PREFIX}_{ip}"
            for direction in ('IN', 'OUT'):
                subprocess.run(
                    ['netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                     f'name={name}_{direction}'],
                    capture_output=True, timeout=10
                )
            self._blocked.discard(ip)
            logger.info(f"Unblocked IP: {ip}")
            return True
        except Exception as e:
            logger.error(f"Failed to unblock {ip}: {e}")
            return False

    def get_blocked(self):
        return list(self._blocked)
