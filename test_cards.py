import logging
import os
import tempfile
import unittest
from unittest.mock import patch

with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, MONITOR_DATA_DIR=folder):
    with patch("logging.FileHandler", return_value=logging.NullHandler()):
        import monitor_server as bot


class ProcessCards(unittest.TestCase):
    def test_ssh_job(self):
        job = dict(user="reports", address="192.0.2.1", fingerprint="SHA256:" + "A"*43)
        msg = "Accepted publickey for reports from 192.0.2.1 port 22 ssh2: ED25519 " + job["fingerprint"]
        item = dict(name="sshd", exe="/usr/sbin/sshd", username="root",
                    verification=bot.VERIFIED_FILE, ssh_accept=msg)
        self.assertEqual(bot.filter_ssh_job([item, item], job, 10, None), ([item], 10))
        self.assertEqual(bot.filter_ssh_job([item], job, 86410, 10), ([item], 86410))
        for field in job:
            rule = dict(job, **{field: "different"})
            self.assertEqual(bot.filter_ssh_job([item], rule, 11, 10), ([item], 10))
        for other in (dict(item, verification="unknown"), dict(item, ssh_accept="Accepted password")):
            self.assertEqual(bot.filter_ssh_job([other], job, 11, 10), ([other], 10))
        child = dict(item, username="reports", ssh_parent=12, ssh_start=20, ssh_accept="")
        with patch.object(bot, "ssh_journal", return_value={12: [(19, msg)]}) as journal:
            self.assertEqual(bot.filter_ssh_job([child], job, 21, 10), ([], 10))
            journal.side_effect = OSError()
            self.assertEqual(bot.filter_ssh_job([child], job, 21, 10), ([child], 10))

    def test_ssh_child_clock_skew(self):
        job = dict(user="reports", address="192.0.2.1", fingerprint="SHA256:" + "A"*43)
        msg = "Accepted publickey for reports from 192.0.2.1 port 22 ssh2: ED25519 " + job["fingerprint"]
        child = dict(name="sshd", exe="/usr/sbin/sshd", username="reports",
                     verification=bot.VERIFIED_FILE, ssh_parent=12, ssh_start=100)
        def visible(delta, message=msg, parent=12, item=child):
            with patch.object(bot, "ssh_journal", return_value={parent: [(100+delta, message)]}):
                return bot.filter_ssh_job([item], job, 110, None)[0]
        for offset in (1.199749, 1.142194, 1.183676, -5, 5):
            self.assertFalse(visible(offset))
        for offset in (-5.01, 5.01):
            self.assertTrue(visible(offset))
        for original in ("reports", "192.0.2.1", "A"*43, "publickey"):
            self.assertTrue(visible(1, msg.replace(original, "B"*len(original))))
        self.assertTrue(visible(1, parent=13))
        self.assertTrue(visible(1, item=dict(child, username="root")))
        self.assertTrue(visible(1, item=dict(child, verification="unknown")))
        self.assertTrue(visible(1, item=dict(child, exe="/tmp/sshd")))

    def test_certificate_filter(self):
        from unittest.mock import Mock
        import hashlib
        proc = Mock(pid=77)
        proc.name.return_value = "certbot"
        proc.username.return_value = "root"
        proc.exe.return_value = "/usr/bin/python3.11"
        proc.cmdline.return_value = ["python3", "/opt/certbot", "renew", "--quiet"]
        job = dict(script="/opt/certbot", python="python3", args=["--quiet"],
                   unit="renew.service", sha256=hashlib.sha256(b"script").hexdigest())
        with patch.object(bot, "CERTIFICATE_JOBS", {"certbot": job}), patch.object(
                bot.Path, "read_bytes", return_value=b"script"), patch.object(
                bot.Path, "read_text", return_value="0::/system.slice/renew.service") as cg:
            self.assertTrue(bot.scheduled_certificate_check(proc))
            cg.return_value = "0::/user.slice"
            self.assertFalse(bot.scheduled_certificate_check(proc))
            cg.return_value = "0::/system.slice/renew.service"
            job["sha256"] = "changed"
            self.assertFalse(bot.scheduled_certificate_check(proc))
        self.assertFalse(bot.scheduled_certificate_check(proc))
        self.assertFalse(bot.should_notify({"certificate_job": True}, "1"))

    def test_summary(self):
        item = dict(name="sh", exe="/usr/bin/dash", username="root", pid=42,
                    create_time="03:00", verification=bot.VERIFIED_FILE, cpu=0, memory_mb=1)
        with patch.object(bot, "send_message") as send:
            bot.send_batch("1", [item, dict(item, name="curl", exe="/usr/bin/curl"),
                                 dict(item, verification="unverified")])
        self.assertEqual(send.call_count, 2)
        self.assertIn("unverified", send.call_args_list[0].args[1])
        self.assertIn("Сетевой запрос", send.call_args.args[1])
        self.assertIn("<b>sh</b>", send.call_args.args[1])

    def test_ssh_cards(self):
        item = dict(name="sshd", exe="/usr/sbin/sshd", username="root", pid=42,
                    create_time="03:00", ssh_start=100, ssh_seen=101)
        events = {42: [(101, "Accepted publickey for alice from 2001:db8::1 port 22 ssh2 SECRET")]}
        with patch.object(bot, "ssh_journal", return_value=events):
            ready = bot.resolve_ssh([item], 110)
        with patch.object(bot, "send_message") as send:
            bot.send_batch("1", ready + [dict(ready[0], pid=43)])
        self.assertEqual(send.call_count, 2)
        self.assertIn("alice · 2001:db8::1 · ключ", send.call_args.args[1])
        self.assertNotIn("SECRET", send.call_args.args[1])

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

class NoiseControls(unittest.TestCase):
    def test_preset(self):
        with tempfile.TemporaryDirectory() as folder,                 patch.object(bot, "IGNORED_FILE", os.path.join(folder, "names.json")),                 patch.object(bot, "IGNORED_MASKS_FILE", os.path.join(folder, "masks.json")),                 patch.object(bot, "ignored_procs", {"custom"}),                 patch.object(bot, "ignored_masks", {"kworker"}),                 patch.object(bot, "user_settings", {"2": bot.DEFAULT_SETTINGS.copy()}), patch.object(bot, "send_message") as send:
            bot._dispatch_callback("noise", "1", 1)
            report = send.call_args.args[1]
            self.assertIn("kworker", report.split("Уже было:")[1])
            self.assertIn("Список общий для всех", report)
            with patch.object(bot, "_save") as save:
                second = bot.remove_noise()
                save.assert_not_called()
            self.assertIn("Добавлено:\n—", second)
            self.assertEqual(bot._load(bot.IGNORED_FILE, []), ["custom", "sessionclean"])
            self.assertEqual(bot._load(bot.IGNORED_MASKS_FILE, []),
                             sorted(["kworker", "^netdata$", r"\.plugin$"]))
            for name in ("kworker/0:1", "nfacct.plugin", "apps.plugin", "netdata", "sessionclean"):
                self.assertFalse(bot.should_notify(dict(name=name, cpu=0, memory_mb=0), "2"), name)
            for name in ("sshd", "bash", "sh", "sftp-server", "python3", "acme.sh",
                         "systemd-timedated", "netdata-helper", "testXplugin"):
                self.assertTrue(bot.should_notify(dict(name=name, cpu=0, memory_mb=0), "2"), name)

    def test_buttons(self):
        self.assertIn(bot.noise_row(), bot.kb_main()["inline_keyboard"])
        for name in ("kworker/u2:0-events_unbound", "nfacct.plugin", "🧪" + "я"*140):
            msg = {"text": "🔔 " + name + " × 2", "entities": [
                {"type": "bold", "offset": 3, "length": len(name.encode("utf-16-le"))//2}]}
            card = bot.fmt_process(dict(name=name, exe="N/A", username="root", pid=42,
                                         create_time="12:00", cpu=0, memory_mb=0))
            self.assertIn(name, card)
            for keyboard in (bot.kb_process, bot.kb_process_compact):
                rows = keyboard(name)["inline_keyboard"]
                self.assertIn(bot.noise_row(), rows)
                self.assertEqual(rows[0][0]["text"], ("Скрыть имя: "+name)[:64])
                self.assertEqual(bot.card_action(rows[0][0]["callback_data"], msg), "add_ignored_"+name)
                if name.startswith("kworker"):
                    self.assertEqual(rows[2][0]["text"], "Скрыть всё, где есть: kworker")
                    self.assertEqual(bot.card_action(rows[2][0]["callback_data"], msg), "add_imask_kworker")
                for button, in rows:
                    self.assertLessEqual(len(button["text"]), 64)
                    self.assertNotIn("\n", button["text"])
                    self.assertLessEqual(len(button["callback_data"].encode()), 64)
                    self.assertNotIn(name, button["callback_data"])

class ScenarioTests(unittest.TestCase):
    def test_only_verified_helper(self):
        from unittest.mock import Mock
        proc = Mock()
        proc.cmdline.return_value = ["bash", bot.QOS_SCRIPT, "1"]
        proc.username.return_value = "netdata"
        proc.exe.return_value = "/usr/bin/bash"
        proc.parent.return_value.username.return_value = "netdata"
        with patch.object(bot, "matches_package", return_value=True) as matches:
            self.assertEqual(bot.bash_scenario(proc), "netdata_qos")
            self.assertEqual(matches.call_count, 3)
            matches.side_effect = [True, True, False]
            self.assertEqual(bot.bash_scenario(proc), "unverified_qos")
            proc.username.return_value = "root"
            self.assertEqual(bot.bash_scenario(proc), "unverified_qos")
            proc.username.return_value = "netdata"
            proc.cmdline.return_value = ["bash", "-c", bot.QOS_SCRIPT]
            self.assertIsNone(bot.bash_scenario(proc))
            proc.cmdline.return_value = ["bash", "/tmp/example.sh"]
            self.assertEqual(bot.bash_scenario(proc), "temporary_script")
            proc.cmdline.side_effect = bot.psutil.AccessDenied()
            self.assertIsNone(bot.bash_scenario(proc))

    def test_filter_per_chat(self):
        settings = {cid: bot.DEFAULT_SETTINGS.copy() for cid in ("1", "2")}
        info = dict(name="bash", username="netdata", exe="/usr/bin/bash",
                    scenario="netdata_qos", cpu=0, memory_mb=2)
        with patch.object(bot, "user_settings", settings), patch.object(bot, "active_users", set(settings)),                 patch.object(bot, "_save"), patch.object(bot, "send_message"),                 patch.object(bot.psutil, "process_iter", return_value=[]):
            self.assertFalse(bot.should_notify(info, "1"))
            bot._dispatch_callback("qos_show", "1", 42)
            self.assertTrue(bot.should_notify(info, "1"))
            self.assertFalse(bot.should_notify(info, "2"))
            bot._dispatch_callback("qos_hide", "1", 42)
            self.assertFalse(bot.should_notify(info, "1"))
            for scenario in (None, "unverified_qos", "temporary_script"):
                other = dict(info, scenario=scenario)
                self.assertTrue(bot.should_notify(other, "1"))
                self.assertEqual(len(bot.process_groups([info, other])), 2)
            self.assertIn(bot.scenario_button(False),
                          bot.kb_process_compact("bash", "netdata_qos")["inline_keyboard"])

class SSHNoiseTests(unittest.TestCase):
    def test_disconnect_and_retry(self):
        info = dict(pid=20, username="sshd", ssh_parent=19, ssh_start=100, ssh_seen=101)
        events = {19: [(102, "Failed password for root")]}
        self.assertEqual(bot.ssh_outcome(info, events), "unknown")
        events[19].append((103, "Connection closed by invalid user test [preauth]"))
        self.assertEqual(bot.ssh_outcome(info, events), "preauth")
        self.assertEqual(bot.ssh_outcome(dict(info, ssh_start=200), events), "unknown")
        self.assertEqual(bot.ssh_outcome(dict(info, username="root"), events), "unknown")
        events[19].append((104, "Accepted publickey for root"))
        self.assertEqual(bot.ssh_outcome(info, events), "accepted")

    def test_queue(self):
        waiting = [dict(pid=n, username="root", ssh_start=100, ssh_seen=101) for n in range(3)]
        events = {0: [(102, "Connection reset by host [preauth]")],
                  1: [(103, "Accepted publickey for user")]}
        with patch.object(bot, "ssh_journal", return_value=events):
            ready = bot.resolve_ssh(waiting, 105)
            self.assertEqual([p["ssh_result"] for p in ready], ["accepted"])
            self.assertEqual(len(waiting), 1)
            self.assertEqual(bot.resolve_ssh(waiting, 146), [])
            self.assertFalse(waiting)

    def test_ssh_journal_recovery(self):
        waiting = [dict(pid=1, username="root", ssh_start=100, ssh_seen=101)]
        with patch.object(bot, "ssh_journal", side_effect=[
                OSError(), {1: [(108, "Accepted publickey for user")]}]):
            self.assertEqual(bot.resolve_ssh(waiting, 105), [])
            self.assertEqual(bot.resolve_ssh(waiting, 110)[0]["ssh_result"], "accepted")
            self.assertFalse(waiting)

    def test_auto_install(self):
        from pathlib import Path
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as folder, patch.object(bot.sys, "platform", "linux"),                 patch.object(bot.os, "geteuid", return_value=0, create=True),                 patch("platform.freedesktop_os_release", return_value={"ID":"debian", "VERSION_ID":"12"}),                 patch.object(bot, "F2B_FILE", Path(folder)/"sshd.local"),                 patch.object(bot, "F2B_MARKER", Path(folder)/"installed"),                 patch.object(Path, "is_dir", return_value=True),                 patch.object(bot.subprocess, "run", return_value=SimpleNamespace(stdout="port 2222\n")) as run:
            with patch.dict(os.environ, MONITOR_AUTO_FAIL2BAN="0"):
                bot.setup_fail2ban()
                run.assert_not_called()
            with patch.object(Path, "exists", autospec=True, side_effect=lambda p: p.as_posix()=="/usr/sbin/sshd"):
                bot.setup_fail2ban()
                self.assertIn("port = 2222", bot.F2B_FILE.read_text())
                self.assertEqual(run.call_args.args[0][-2:], ("status","sshd"))

class ReleaseTests(unittest.TestCase):
    def test_update_permissions(self):
        cq = {"id": "q", "data": "update:check", "from": {"id": 7},
              "message": {"chat": {"type": "private", "id": 7}, "message_id": 1}}
        with patch.object(bot, "_load", return_value=7), patch.object(bot, "answer_callback"), patch.object(bot, "update_action") as action:
            bot.handle_callback(cq)
            action.assert_called_once_with("7", 1, "update:check")
            cq["from"]["id"] = 8
            bot.handle_callback(cq)
            cq["from"]["id"] = 7
            cq["message"]["chat"]["type"] = "group"
            bot.handle_callback(cq)
            self.assertEqual(action.call_count, 1)

    def test_update_confirmation(self):
        with patch.object(bot.requests, "get") as get, patch.object(bot, "install_version") as install, patch.object(bot, "send_message"):
            get.return_value.text = "3.0.0"
            bot.update_action("7", 1, "update:check")
            bot.update_action("7", 1, "update:2.9.0")
            install.assert_not_called()
            bot.update_action("7", 1, "update:3.0.0")
            install.assert_called_once_with("3.0.0")

    def test_install_and_recovery(self):
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder, patch.object(bot, "save_all"), patch.object(bot.requests, "get") as get, patch.object(bot.os, "execv") as restart, patch.object(bot, "TELEGRAM_TOKEN", "test-token"):
            path = Path(folder) / "monitor.py"
            config = path.parent / "certificate_jobs.json"
            config.write_bytes(b'{"acme":{}}')
            path.write_bytes(b"old")
            with patch.object(bot, "__file__", str(path)):
                src = b'VERSION = "3.0.0"\nTELEGRAM_TOKEN = "placeholder"\n'
                get.return_value.content = src + b"def"
                with self.assertRaises(SyntaxError):
                    bot.install_version("3.0.0")
                self.assertEqual(path.read_bytes(), b"old")
                get.return_value.content = src
                restart.side_effect = OSError()
                with self.assertRaises(OSError):
                    bot.install_version("3.0.0")
                self.assertEqual(path.read_bytes(), b"old")
                restart.side_effect = None
                bot.install_version("3.0.0")
                self.assertEqual(config.read_bytes(), b'{"acme":{}}')
                self.assertIn(b'"test-token"', path.read_bytes())
                self.assertEqual(path.with_suffix(".py.bak").read_bytes(), b"old")

    def test_one_notification_per_login(self):
        parent = dict(pid=19, username="root", ssh_start=100, ssh_seen=101)
        child = dict(parent, pid=20, username="sshd", ssh_parent=19)
        events = {19: [(102, "Accepted publickey for root")]}
        seen = {}
        with patch.object(bot, "ssh_journal", return_value=events):
            self.assertEqual(bot.resolve_ssh([parent], 105, seen), [parent])
            self.assertEqual(bot.resolve_ssh([child], 110, seen), [])
            events[19].append((112, "Accepted password for user"))
            self.assertEqual(len(bot.resolve_ssh([dict(parent, ssh_start=111)], 115, seen)), 1)

    def test_public_addresses(self):
        from types import SimpleNamespace
        entries = [SimpleNamespace(family=bot.socket.AF_INET, address=a)
                   for a in ("127.0.0.1", "10.1.1.1", "8.8.8.8", "8.8.8.8", "224.0.0.1")]
        with patch.object(bot.psutil, "net_if_addrs", return_value={"eth0": entries}):
            self.assertEqual(bot.public_addresses(), "<code>8.8.8.8</code>")
            entries.clear()
            self.assertIn("не найден", bot.public_addresses())

    def test_blocked_chat(self):
        with patch.object(bot, "blocked_chats", set()), patch.object(bot, "active_users", {"1"}), patch.object(bot.SESSION, "post") as post:
            post.return_value.json.return_value = dict(error_code=403, description="Forbidden: bot was blocked by the user")
            bot.send_message("1", "a")
            bot.send_message("1", "b")
            self.assertEqual(post.call_count, 1)
            post.return_value.json.return_value = dict(ok=True, result={"message_id": 1})
            bot.cmd_start("1", "test")
            self.assertEqual(post.call_count, 2)

    def test_menu_navigation(self):
        for keyboard in (bot.kb_process, bot.kb_process_compact):
            button = keyboard("sshd")["inline_keyboard"][-1][0]
            self.assertEqual(button["text"], "🏠 Главное меню")
            with patch.object(bot, "send_message") as send:
                bot._dispatch_callback(button["callback_data"], "1", 42)
                send.assert_called_once_with("1", "🏠 <b>Главное меню</b>", markup=bot.kb_main())
        with patch.object(bot, "_tg") as tg:
            bot.send_message("1", "test")
            self.assertEqual(tg.call_args.kwargs["reply_markup"]["inline_keyboard"][0][0]["callback_data"], "menu_main")
            bot.send_message("1", "menu", markup=bot.kb_main())
            self.assertEqual(tg.call_args.kwargs["reply_markup"], bot.kb_main())

    def test_register_menu(self):
        other = {"command": "status", "description": "Status"}
        with patch.object(bot, "_tg", return_value=[other]) as tg:
            bot.register_menu()
            commands = tg.call_args.kwargs["commands"]
            self.assertEqual(commands[0]["command"], "menu")
            self.assertEqual(commands[1:], [other])
            tg.reset_mock()
            tg.return_value = commands
            bot.register_menu()
            tg.assert_called_once_with("getMyCommands")
