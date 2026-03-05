import threading
import time
import psutil
from datetime import datetime
from utils.logger import setup_logger

logger = setup_logger(__name__)
SUSPICIOUS_PORTS = {4444, 1337, 31337, 9999, 12345, 54321, 6667, 6668, 6669, 8888, 1234}


class NetworkMonitor(threading.Thread):
    def __init__(self, event_callback):
        super().__init__(daemon=True)
        self.event_callback = event_callback
        self._running = False
        self._prev_connections = set()
        self._conn_attempts = {}

    def run(self):
        self._running = True
        logger.info("Network monitor started")
        while self._running:
            try:
                self._check_connections()
            except Exception as e:
                logger.error(f"Network monitor error: {e}")
            time.sleep(2)

    def stop(self):
        self._running = False

    def _check_connections(self):
        try:
            connections = psutil.net_connections(kind='inet')
            current = set()
            now = time.time()

            for conn in connections:
                if not conn.raddr:
                    continue
                remote_ip = conn.raddr.ip
                remote_port = conn.raddr.port
                key = (conn.laddr.port if conn.laddr else 0, remote_ip, remote_port, conn.pid)
                current.add(key)

                # Track rapid connections per remote IP (port scan detection)
                self._conn_attempts.setdefault(remote_ip, [])
                self._conn_attempts[remote_ip].append(now)
                self._conn_attempts[remote_ip] = [t for t in self._conn_attempts[remote_ip] if now - t < 60]

                if len(self._conn_attempts[remote_ip]) > 15:
                    self.event_callback({
                        'type': 'network', 'subtype': 'port_scan',
                        'source_ip': remote_ip,
                        'count': len(self._conn_attempts[remote_ip]),
                        'timestamp': datetime.now().isoformat(),
                        'description': f'Port scan detected from {remote_ip}: {len(self._conn_attempts[remote_ip])} connections in 60s',
                        'pid': conn.pid
                    })

                # New outbound connection
                if key not in self._prev_connections and conn.status == 'ESTABLISHED':
                    self.event_callback({
                        'type': 'network', 'subtype': 'new_connection',
                        'remote_ip': remote_ip, 'remote_port': remote_port,
                        'local_port': conn.laddr.port if conn.laddr else 0,
                        'pid': conn.pid,
                        'timestamp': datetime.now().isoformat(),
                        'description': f'New connection → {remote_ip}:{remote_port}'
                    })

                # Suspicious port check
                if remote_port in SUSPICIOUS_PORTS:
                    self.event_callback({
                        'type': 'network', 'subtype': 'suspicious_port',
                        'remote_ip': remote_ip, 'remote_port': remote_port,
                        'pid': conn.pid,
                        'timestamp': datetime.now().isoformat(),
                        'description': f'Connection to suspicious port {remote_port} ({remote_ip})'
                    })

            self._prev_connections = current
        except Exception as e:
            logger.debug(f"Connection check error: {e}")

    def get_current_connections(self):
        result = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                try:
                    name = psutil.Process(conn.pid).name() if conn.pid else 'Unknown'
                except Exception:
                    name = 'Unknown'
                result.append({
                    'pid': conn.pid or 0,
                    'process': name,
                    'local': f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else '-',
                    'remote': f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else '-',
                    'status': conn.status or '-',
                    'risk': '⚠️' if (conn.raddr and conn.raddr.port in SUSPICIOUS_PORTS) else ''
                })
        except Exception as e:
            logger.error(f"get_current_connections error: {e}")
        return result
