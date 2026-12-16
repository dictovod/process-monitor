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

    def test_file_check(self):
        import hashlib
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"example")
        try:
            checksum = hashlib.md5(b"example", usedforsecurity=False).hexdigest()
            with patch.object(bot.os, "readlink", return_value=tmp.name),                     patch("builtins.open", side_effect=lambda *args: __import__("io").open(tmp.name, "rb")),                     patch.object(bot, "package_record") as record:
                for value, icon in [(("demo", checksum), "✅"), (("demo", "0"*32), "⚠️"), (None, "❔")]:
                    record.return_value = value
                    self.assertIn(icon, bot.verify_executable(1, tmp.name))
        finally:
            os.unlink(tmp.name)

    def test_check_command(self):
        with patch.object(bot, "active_users", {"1"}), patch.object(bot, "send_message") as send,                 patch.object(bot.psutil, "process_iter", return_value=[]):
            bot.handle_command({"text": "/check", "chat": {"id": 1}})
            self.assertIn("lightdm", send.call_args.args[1])
            bot._dispatch_callback("check_login", "1", 42)
            self.assertEqual(send.call_count, 2)

class Updates(unittest.TestCase):
    def test_links_and_version(self):
        from pathlib import Path
        self.assertEqual(bot.VERSION, Path(__file__).with_name("VERSION").read_text().strip())
        self.assertGreater(bot.version_number("2.10.0"), bot.version_number("2.9.9"))
        with self.assertRaises(ValueError):
            bot.version_number("<b>2.9.9</b>")
        self.assertIn(bot.REPO, [b.get("url") for row in bot.kb_main()["inline_keyboard"] for b in row])
        with patch.object(bot, "send_message") as send:
            bot._dispatch_callback("menu_about", "1", 42)
            send.assert_called_once_with("1", bot.about_text(), markup=bot.kb_about(), edit_id=42)

    def test_admin_only_once(self):
        with tempfile.TemporaryDirectory() as folder,                 patch.object(bot, "UPDATE_STATE", os.path.join(folder, "notice.json")),                 patch.object(bot, "ADMIN_FILE", os.path.join(folder, "admin.json")),                 patch.object(bot, "active_users", {"1", "2"}),                 patch.object(bot, "latest_version", None),                 patch.object(bot.requests, "get") as get, patch.object(bot, "send_message") as send:
            get.return_value.text = "99.0.0"
            bot.check_version()
            send.assert_not_called()
            bot._save(bot.ADMIN_FILE, 1)
            get.return_value.text = bot.VERSION
            bot.check_version()
            send.assert_not_called()
            get.return_value.text = "99.0.0"
            send.return_value = None
            bot.check_version()
            send.return_value = 10
            bot.check_version()
            bot.check_version()
            self.assertEqual(send.call_count, 2)
            self.assertEqual(send.call_args.args[0], "1")
