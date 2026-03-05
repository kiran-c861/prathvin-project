import winreg
import sys
import os

APP_NAME = "AI Threat Detection System"
APP_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def enable_auto_start():
    try:
        exe = sys.executable
        script = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'main.py'))
        command = f'"{exe}" "{script}" --minimized'
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, APP_KEY, 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, command)
        winreg.CloseKey(key)
        return True
    except Exception:
        return False


def disable_auto_start():
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, APP_KEY, 0, winreg.KEY_SET_VALUE)
        winreg.DeleteValue(key, APP_NAME)
        winreg.CloseKey(key)
        return True
    except FileNotFoundError:
        return True
    except Exception:
        return False


def is_auto_start_enabled():
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, APP_KEY, 0, winreg.KEY_READ)
        winreg.QueryValueEx(key, APP_NAME)
        winreg.CloseKey(key)
        return True
    except Exception:
        return False
