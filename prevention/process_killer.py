import psutil
from utils.logger import setup_logger

logger = setup_logger(__name__)


class ProcessKiller:
    def kill(self, pid, name=''):
        try:
            proc = psutil.Process(pid)
            # Gather forensic info before killing
            info = {'name': proc.name(), 'exe': '', 'cmdline': []}
            try:
                info['exe'] = proc.exe()
                info['cmdline'] = proc.cmdline()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            proc.kill()
            proc.wait(timeout=5)
            logger.info(f"Killed PID {pid} ({info['name']})")
            return True, info
        except psutil.NoSuchProcess:
            return True, {'name': name, 'note': 'already exited'}
        except psutil.AccessDenied:
            logger.error(f"Access denied killing PID {pid}")
            return False, {}
        except Exception as e:
            logger.error(f"Kill PID {pid} failed: {e}")
            return False, {}
