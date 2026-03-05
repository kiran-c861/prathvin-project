import subprocess
from utils.logger import setup_logger

logger = setup_logger(__name__)


class AccountProtector:
    def __init__(self):
        self._locked = []

    def lock_account(self, username):
        try:
            result = subprocess.run(
                ['net', 'user', username, '/active:no'],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                self._locked.append(username)
                logger.info(f"Locked account: {username}")
                return True, f"Account '{username}' locked successfully"
            else:
                return False, result.stderr.strip()
        except Exception as e:
            logger.error(f"Lock account error: {e}")
            return False, str(e)

    def unlock_account(self, username):
        try:
            result = subprocess.run(
                ['net', 'user', username, '/active:yes'],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                if username in self._locked:
                    self._locked.remove(username)
                logger.info(f"Unlocked account: {username}")
                return True, f"Account '{username}' unlocked"
            else:
                return False, result.stderr.strip()
        except Exception as e:
            logger.error(f"Unlock account error: {e}")
            return False, str(e)

    def get_locked(self):
        return list(self._locked)
