r"""The GUI's settings store: HKCU\Software\EventHawk\GUI on Windows, as before.

``QSettings("EventHawk", "GUI")`` always uses the native store: Qt ignores
``QSettings.setDefaultFormat`` for that constructor, so the tests that pointed
the default format at a temporary INI folder still read, wrote and cleared the
user's real settings.  Built with the default format explicitly, production
is unchanged (the default is the native store) and a test's temporary folder
is honoured.  ``EVENTHAWK_SETTINGS_DIR`` (set by the test runner and the test
helpers, like ``EVENTHAWK_CASE_DIR``) puts the settings in an INI file there.
"""
from __future__ import annotations

import os


def gui_settings():
    from PySide6.QtCore import QSettings
    d = os.environ.get("EVENTHAWK_SETTINGS_DIR")
    if d:
        return QSettings(os.path.join(d, "EventHawk", "GUI.ini"), QSettings.Format.IniFormat)
    return QSettings(QSettings.defaultFormat(), QSettings.Scope.UserScope, "EventHawk", "GUI")
