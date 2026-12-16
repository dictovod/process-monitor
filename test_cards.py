import logging
import os
import tempfile
import unittest
from unittest.mock import patch

with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, MONITOR_DATA_DIR=folder):
    with patch("logging.FileHandler", return_value=logging.NullHandler()):
        import monitor_server as bot


class ProcessCards(unittest.TestCase):
    def test_descriptions(self):
        for name in ("lightdm", "(sd-pam)", "pulseaudio", "lightdm-gtk-greeter",
                     "at-spi-bus-launcher", "at-spi2-registryd"):
            binary = "systemd" if name == "(sd-pam)" else name
            hint = bot.process_hint(dict(name=name, exe="/usr/bin/" + binary))
            self.assertIn("ℹ️", hint)
            self.assertIn(bot.PROCESS_GUIDE[name], hint)

    def test_indicators(self):
        for path, icon in [("/tmp/lightdm", "⚠️"), ("N/A", "❔"),
                           ("/usr/bin/other", "⚠️"), ("/home/lightdm", "⚠️")]:
            self.assertIn(icon, bot.process_hint(dict(name="lightdm", exe=path)))

    def test_groups_and_html(self):
        item = dict(name="<app>", exe="/usr/bin/<app>", username="a&b",
                    pid=1, create_time="12:00", cpu=1, memory_mb=2, cmdline="secret")
        groups = bot.process_groups([item, item, dict(item, username="root"),
                                     dict(item, exe="/tmp/app")])
        self.assertEqual([len(g) for g in groups], [2, 1, 1])
        card = bot.fmt_process(item, 2)
        for part in ("&lt;app&gt;", "a&amp;b", "× 2", "❔"):
            self.assertIn(part, card)
        self.assertNotIn("secret", card)
