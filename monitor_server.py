#!/usr/bin/env python3
"""
Process Monitor Pro — профессиональный Telegram-бот мониторинга процессов
Версия 2.3
"""

from html import escape
import hashlib
import socket
import ipaddress
import stat
from pathlib import Path
from functools import lru_cache
import subprocess
import sys
import os
import re

# Автоустановка зависимостей
def _install_deps():
    pkgs = ["psutil", "requests"]
    for pkg in pkgs:
        try:
            __import__(pkg)
        except ImportError:
            subprocess.check_call([sys.executable, "-m", "pip", "install", pkg, "--quiet", "--break-system-packages"])

_install_deps()

import psutil
import requests
import time
import json
import logging
from datetime import datetime
from typing import Optional, Dict, List, Set, Any
from threading import Thread, Lock, Event
from collections import defaultdict

# ─────────────────────────────────────────────
#  КОНФИГУРАЦИЯ — измени токен здесь
# ─────────────────────────────────────────────
TELEGRAM_TOKEN = "YOUR_BOT_TOKEN"
CHECK_INTERVAL  = 5          # секунд между проверками процессов
BASE_DIR        = os.environ.get("MONITOR_DATA_DIR", "/root/Desktop/process-monitor")
LOG_FILE        = f"{BASE_DIR}/monitor.log"

# ─── пути к файлам данных ───
IGNORED_FILE         = f"{BASE_DIR}/ignored_processes.json"
USERS_FILE           = f"{BASE_DIR}/active_users.json"
SETTINGS_FILE        = f"{BASE_DIR}/user_settings.json"
WHITELIST_FILE       = f"{BASE_DIR}/whitelist.json"
STATS_FILE           = f"{BASE_DIR}/stats.json"
IGNORED_MASKS_FILE   = f"{BASE_DIR}/ignored_masks.json"
WHITELIST_MASKS_FILE = f"{BASE_DIR}/whitelist_masks.json"

# ─── системные процессы (игнорируются по умолчанию) ───
DEFAULT_SYSTEM = {
    "systemd","kthreadd","rcu_gp","rcu_par_gp","kworker","kcompactd",
    "ksoftirqd","migration","watchdog","cpuhp","kdevtmpfs","netns",
    "khungtaskd","oom_reaper","writeback","kblockd","kintegrityd",
    "devfreq_wq","watchdogd","kswapd",
    "python","grep","cat","ls","ps","top","htop","systemd-journald",
    "systemd-udevd","systemd-logind","dbus-daemon","NetworkManager",
    "rsyslogd","cron","agetty","login",
}

DEFAULT_SETTINGS: Dict[str, Any] = {
    "mode": "blacklist",          # blacklist | whitelist | smart
    "group_notifications": True,
    "group_interval": 30,         # секунд для группировки
    "quiet_hours_enabled": False,
    "quiet_hours_start": "22:00",
    "quiet_hours_end":   "08:00",
    "ignore_system": True,
    "min_cpu_percent": 0.0,
    "min_memory_mb":  0.0,
    "track_stats": True,
}

# ─────────────────────────────────────────────
#  ЛОГИРОВАНИЕ
# ─────────────────────────────────────────────
os.makedirs(BASE_DIR, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("monitor")

# ─────────────────────────────────────────────
#  ГЛОБАЛЬНОЕ СОСТОЯНИЕ
# ─────────────────────────────────────────────
_lock               = Lock()
known_pids:         Set[int]         = set()
ignored_procs:      Set[str]         = set()
whitelist_procs:    Set[str]         = set()
ignored_masks:      Set[str]         = set()
whitelist_masks:    Set[str]         = set()
active_users:       Set[str]         = set()
user_settings:      Dict[str, Dict]  = {}
process_stats:      Dict[str, List]  = defaultdict(list)
pending:            Dict[str, List]  = defaultdict(list)   # chat_id → [info, ...]
last_update_id:     int              = 0
stop_event:         Event            = Event()

# ─────────────────────────────────────────────
#  УТИЛИТЫ: JSON-хранилище
# ─────────────────────────────────────────────
def _load(path: str, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

def _save(path: str, data) -> None:
    with _lock:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)   # атомарная запись

def load_all() -> None:
    global ignored_procs, whitelist_procs, ignored_masks, whitelist_masks
    global active_users, user_settings, process_stats
    ignored_procs   = set(_load(IGNORED_FILE,  list(DEFAULT_SYSTEM)))
    whitelist_procs = set(_load(WHITELIST_FILE, []))
    ignored_masks   = set(_load(IGNORED_MASKS_FILE,   []))   # FIX: были локальными
    whitelist_masks = set(_load(WHITELIST_MASKS_FILE, []))   # FIX: были локальными
    active_users    = set(str(u) for u in _load(USERS_FILE, []))
    user_settings   = _load(SETTINGS_FILE, {})
    process_stats   = defaultdict(list, _load(STATS_FILE, {}))
    for uid in active_users:
        user_settings.setdefault(uid, DEFAULT_SETTINGS.copy())

def save_all() -> None:
    _save(IGNORED_FILE,        list(ignored_procs))
    _save(WHITELIST_FILE,      list(whitelist_procs))
    _save(IGNORED_MASKS_FILE,  list(ignored_masks))
    _save(WHITELIST_MASKS_FILE,list(whitelist_masks))
    _save(USERS_FILE,          list(active_users))
    _save(SETTINGS_FILE,       user_settings)
    _save(STATS_FILE,          dict(process_stats))

def get_settings(chat_id: str) -> Dict:
    if chat_id not in user_settings:
        user_settings[chat_id] = DEFAULT_SETTINGS.copy()
        _save(SETTINGS_FILE, user_settings)
    return user_settings[chat_id]

# ─────────────────────────────────────────────
#  УТИЛИТЫ: МАСКИ
# ─────────────────────────────────────────────
def _mask_match(name: str, masks) -> bool:
    """
    Проверяет совпадение имени процесса с любой из масок.
    Поддерживает regex (re.search) с fallback на простое вхождение подстроки.
    Благодаря этому работает с именами вроде runc:[2:INIT], containerd-shim и т.п.
    """
    for mask in tuple(masks):
        try:
            if re.search(mask, name):
                return True
        except re.error:
            # невалидный regex — используем как подстроку
            if mask in name:
                return True
    return False

def _make_prefix(name: str) -> str:
    """
    Извлекает «чистый» префикс из имени процесса для предложения маски.
    Обрезает по разделителям: / \\ - [ ] : пробел
    Пример: runc:[2:INIT] → runc, containerd-shim → containerd
    """
    prefix = re.split(r"[/\\\-\[\]:\s]", name)[0]
    return prefix[:35]

# ─────────────────────────────────────────────
#  TELEGRAM API
# ─────────────────────────────────────────────
BASE_URL = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}"
SESSION  = requests.Session()
SESSION.headers.update({"Content-Type": "application/json"})

blocked_chats = set()


def _tg(method: str, **kwargs) -> Optional[Dict]:
    try:
        r = SESSION.post(f"{BASE_URL}/{method}", json=kwargs, timeout=35)
        data = r.json()
        if not data.get("ok"):
            if (method == "sendMessage" and data.get("error_code") == 403
                    and "bot was blocked by the user" in data.get("description", "")):
                blocked_chats.add(str(kwargs["chat_id"]))
            log.warning("TG %s error: %s", method, data.get("description", "?"))
            return None
        return data.get("result")
    except Exception as e:
        log.error("TG %s exception: %s", method, e)
        return None

def send_message(chat_id: str, text: str,
                 markup: dict = None,
                 edit_id: int = None,
                 parse_mode: str = "HTML") -> Optional[int]:
    if str(chat_id) in blocked_chats:
        return None
    params = dict(chat_id=chat_id, text=text, parse_mode=parse_mode)
    if markup is None:
        markup = {"inline_keyboard": []}
    if "inline_keyboard" in markup:
        rows = markup["inline_keyboard"]
        if not any(btn.get("callback_data") in ("menu_main", "menu_open", "do_stop")
                   for row in rows for btn in row):
            markup = {**markup, "inline_keyboard": rows + [
                [{"text": "🏠 Главное меню", "callback_data": "menu_main"}]]}
    params["reply_markup"] = markup
    if edit_id:
        params["message_id"] = edit_id
        res = _tg("editMessageText", **params)
    else:
        res = _tg("sendMessage", **params)
    if isinstance(res, dict):
        return res.get("message_id")
    return None

def answer_callback(callback_id: str, text: str = "") -> None:
    _tg("answerCallbackQuery", callback_query_id=callback_id, text=text)

def send_document(chat_id: str, filename: str, content: str, caption: str = "") -> bool:
    """Отправляет текстовый файл пользователю через Telegram."""
    try:
        import io
        file_bytes = content.encode("utf-8")
        # Используем отдельный запрос без Content-Type: application/json,
        # иначе multipart/form-data не работает
        r = requests.post(
            f"{BASE_URL}/sendDocument",
            data={"chat_id": chat_id, "caption": caption, "parse_mode": "HTML"},
            files={"document": (filename, io.BytesIO(file_bytes), "application/octet-stream")},
            timeout=60,
        )
        data = r.json()
        if not data.get("ok"):
            log.warning("sendDocument error: %s", data.get("description", "?"))
            return False
        return True
    except Exception as e:
        log.error("sendDocument exception: %s", e)
        return False

def get_updates(offset: int, timeout: int = 30) -> List[Dict]:
    res = _tg("getUpdates", offset=offset, timeout=timeout,
               allowed_updates=["message", "callback_query"])
    return res if isinstance(res, list) else []

# ─────────────────────────────────────────────
#  МЕНЮ / КЛАВИАТУРЫ
# ─────────────────────────────────────────────
VERSION = "2.9.2"
REPO = "https://github.com/dictovod/process-monitor"
VERSION_URL = "https://raw.githubusercontent.com/dictovod/process-monitor/main/VERSION"
UPDATE_STATE = os.path.join(BASE_DIR, "update_notice.json")
ADMIN_FILE = os.path.join(BASE_DIR, "update_admin.json")
latest_version = None


def version_number(value):
    if not re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){2}", value):
        raise ValueError("Некорректный номер версии")
    return tuple(map(int, value.split(".")))


def atomic_script(path, content):
    import tempfile
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        except Exception:
            f.close()
            tmp.unlink()
            raise
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def install_version(version):
    if version_number(version) <= version_number(VERSION):
        raise ValueError("Версия устарела")
    url = f"https://raw.githubusercontent.com/dictovod/process-monitor/refs/tags/v{version}/monitor_server.py"
    response = requests.get(url, timeout=15)
    response.raise_for_status()
    source = response.content.decode("utf-8")
    if re.findall(r'^VERSION = "([^"]+)"$', source, re.M) != [version]:
        raise ValueError("Версия файла не совпадает")
    source, count = re.subn(r'^TELEGRAM_TOKEN = "[^"]*"$',
                            lambda _: "TELEGRAM_TOKEN = " + json.dumps(TELEGRAM_TOKEN),
                            source, flags=re.M)
    if count != 1:
        raise ValueError("Нет единственной строки токена")
    path = Path(__file__).resolve()
    compile(source, str(path), "exec")
    save_all()
    original = path.read_bytes()
    atomic_script(path.with_suffix(".py.bak"), original)
    atomic_script(path, source.encode("utf-8"))
    try:
        os.execv(sys.executable, [sys.executable, str(path), *sys.argv[1:]])
    except OSError:
        atomic_script(path, original)
        raise


def update_action(cid, mid, action):
    response = requests.get(VERSION_URL, timeout=10)
    response.raise_for_status()
    version = response.text.strip()
    if version_number(version) <= version_number(VERSION):
        send_message(cid, f"Установлена версия {VERSION}. Новых версий нет.",
                     markup=kb_about(), edit_id=mid)
    elif action == "update:" + version:
        send_message(cid, f"Устанавливаю {version}. После перезапуска проверьте /about.", edit_id=mid)
        install_version(version)
    else:
        send_message(cid, f"Обновить {VERSION} до {version} с GitHub и перезапустить бота?",
                     markup={"inline_keyboard": [[
                         {"text": "Установить " + version, "callback_data": "update:" + version},
                         {"text": "Отмена", "callback_data": "menu_about"}]]}, edit_id=mid)


def kb_about():
    return {"inline_keyboard": [
        [{"text": "🔄 Обновить бота", "callback_data": "update:check"}],
        [{"text": "📦 Исходный код", "url": REPO + "/tree/main"},
         {"text": "📝 История изменений", "url": REPO + "/blob/main/CHANGELOG.md"}],
        [{"text": "🐞 Сообщить об ошибке", "url": REPO + "/issues/new"}],
        [{"text": "⭐ Поддержать проект на GitHub", "url": REPO}],
        [{"text": "🏠 Главное меню", "callback_data": "menu_main"}],
    ]}


def about_text():
    latest = latest_version
    if not latest:
        status = "Нет свежих данных с GitHub."
    elif version_number(latest) > version_number(VERSION):
        status = f"Доступна версия {latest}. Обновление доступно администратору."
    else:
        status = "На GitHub нет более новой версии."
    return (
        f"🛡 <b>Process Monitor {VERSION}</b>\n"
        "Автор · dictovod\nПлатформа · Linux\n\n"
        "Бот сообщает о новых процессах, объясняет их назначение "
        "и сверяет файлы с контрольными суммами пакетов Debian.\n\n"
        f"{status}\nПроверка обновлений каждые 12 часов."
    )


def check_version():
    global latest_version
    response = requests.get(VERSION_URL, timeout=10)
    response.raise_for_status()
    value = response.text.strip()
    newer = version_number(value) > version_number(VERSION)
    latest_version = value
    admin = str(_load(ADMIN_FILE, ""))
    if not newer or not re.fullmatch(r"[1-9][0-9]{0,18}", admin) or admin not in active_users:
        return
    notice = {"admin": admin, "version": value}
    if _load(UPDATE_STATE, {}) == notice:
        return
    if send_message(admin, f"📦 Доступен Process Monitor {value}. Установлена версия {VERSION}. "
                    "Нажмите «Обновить бота».", markup=kb_about()):
        _save(UPDATE_STATE, notice)


def update_checker():
    global latest_version
    while not stop_event.is_set():
        try:
            check_version()
            log.info("GitHub version: %s", latest_version)
        except Exception as exc:
            latest_version = None
            log.warning("Проверка обновлений: %s", type(exc).__name__)
        stop_event.wait(12 * 3600)


def register_menu():
    commands = _tg("getMyCommands")
    if not isinstance(commands, list):
        return
    menu = {"command": "menu", "description": "🏠 Главное меню"}
    updated = [menu] + [item for item in commands if item["command"] != "menu"]
    if updated != commands and len(updated) <= 100:
        _tg("setMyCommands", commands=updated)


def kb_main() -> dict:
    return {"inline_keyboard": [
        noise_row(),
        [{"text": "🔎 Сценарий Netdata", "callback_data": "scenario"}],
        [{"text": "🔎 Проверить службы входа", "callback_data": "check_login"}],
        [{"text": "📊 Статус системы",       "callback_data": "sys_status"}],
        [{"text": "⚙️ Настройки",            "callback_data": "menu_settings"}],
        [{"text": "📋 Управление списками",   "callback_data": "menu_lists"}],
        [{"text": "🎭 Управление масками",    "callback_data": "menu_masks"}],
        [{"text": "📈 Статистика процессов",  "callback_data": "menu_stats"}],
        [{"text": "📤 Экспорт списков",       "callback_data": "menu_export"}],
        [{"text": "❓ Помощь",                "callback_data": "menu_help"}],
        [{"text": "🐙 Проект на GitHub", "url": REPO},
         {"text": "ℹ️ О боте", "callback_data": "menu_about"}],
        [{"text": "🔕 Отключить уведомления", "callback_data": "do_stop"}],
    ]}

def kb_settings(cid: str) -> dict:
    s = get_settings(cid)
    mode_label = {"blacklist": "🚫 Чёрный список", "whitelist": "⭐ Белый список", "smart": "🧠 Умный"}
    qh = f" ({s['quiet_hours_start']}–{s['quiet_hours_end']})" if s["quiet_hours_enabled"] else ""
    return {"inline_keyboard": [
        [{"text": f"Режим: {mode_label[s['mode']]}", "callback_data": "toggle_mode"}],
        [{"text": ("✅" if s["group_notifications"] else "❌") + " Группировка уведомлений", "callback_data": "toggle_group"}],
        [{"text": ("✅" if s["ignore_system"]        else "❌") + " Игнорировать системные",  "callback_data": "toggle_system"}],
        [{"text": ("✅" if s["track_stats"]          else "❌") + " Сбор статистики",         "callback_data": "toggle_stats"}],
        [{"text": f"🔇 Тихие часы{qh}",              "callback_data": "menu_quiet"}],
        [{"text": f"⚙️ CPU порог: {s['min_cpu_percent']}%",  "callback_data": "set_cpu"}],
        [{"text": f"💾 RAM порог: {s['min_memory_mb']} MB",  "callback_data": "set_ram"}],
        [{"text": "🔙 Главное меню",                  "callback_data": "menu_main"}],
    ]}

def kb_quiet(cid: str) -> dict:
    s = get_settings(cid)
    return {"inline_keyboard": [
        [{"text": ("✅" if s["quiet_hours_enabled"] else "❌") + " Тихие часы вкл/выкл", "callback_data": "toggle_quiet"}],
        [{"text": "⏰ Изменить: /quiet HH:MM-HH:MM", "callback_data": "hint_quiet"}],
        [{"text": "🔙 Настройки", "callback_data": "menu_settings"}],
    ]}

def kb_lists() -> dict:
    return {"inline_keyboard": [
        [{"text": "🚫 Игнорируемые процессы", "callback_data": "list_ignored_0"}],
        [{"text": "⭐ Белый список",           "callback_data": "list_whitelist_0"}],
        [{"text": "🔙 Главное меню",           "callback_data": "menu_main"}],
    ]}

def kb_masks() -> dict:
    return {"inline_keyboard": [
        [{"text": "🔇 Маски игнора",     "callback_data": "masks_ignored_0"}],
        [{"text": "✅ Маски белого списка","callback_data": "masks_whitelist_0"}],
        [{"text": "🔙 Главное меню",     "callback_data": "menu_main"}],
    ]}

def kb_export() -> dict:
    return {"inline_keyboard": [
        [{"text": "📄 Файл: игнорируемые процессы",  "callback_data": "export_file_ignored"}],
        [{"text": "📄 Файл: белый список",            "callback_data": "export_file_whitelist"}],
        [{"text": "📄 Файл: маски игнора",            "callback_data": "export_file_imasks"}],
        [{"text": "📄 Файл: маски вайтлиста",         "callback_data": "export_file_wmasks"}],
        [{"text": "📦 Всё одним файлом",              "callback_data": "export_file_all"}],
        [{"text": "🔙 Главное меню",                  "callback_data": "menu_main"}],
    ]}

def kb_list_page(list_type: str, page: int, total_pages: int,
                 items: List[str]) -> dict:
    PER   = 8
    start = page * PER
    rows  = []
    for item in items[start:start + PER]:
        cb = f"del:{list_type}:{name_id(item)}"
        rows.append([{"text": button_text(f"🗑 {item}"), "callback_data": cb}])
    nav = []
    if page > 0:
        nav.append({"text": "◀️ Назад",   "callback_data": f"list_{list_type}_{page-1}"})
    if page < total_pages - 1:
        nav.append({"text": "Вперёд ▶️", "callback_data": f"list_{list_type}_{page+1}"})
    if nav:
        rows.append(nav)
    rows.append([{"text": "🗑 Очистить всё", "callback_data": f"clear_{list_type}"}])
    rows.append([{"text": "🔙 Списки",       "callback_data": "menu_lists"}])
    return {"inline_keyboard": rows}

def kb_masks_page(mask_type: str, page: int, total_pages: int,
                  items: List[str]) -> dict:
    PER   = 8
    start = page * PER
    rows  = []
    for item in items[start:start + PER]:
        cb = f"maskdel:{mask_type}:{name_id(item)}"
        rows.append([{"text": button_text(f"🗑 {item}"), "callback_data": cb}])
    nav = []
    if page > 0:
        nav.append({"text": "◀️ Назад",   "callback_data": f"masks_{mask_type}_{page-1}"})
    if page < total_pages - 1:
        nav.append({"text": "Вперёд ▶️", "callback_data": f"masks_{mask_type}_{page+1}"})
    if nav:
        rows.append(nav)
    rows.append([{"text": "🗑 Очистить все маски", "callback_data": f"clearmasks_{mask_type}"}])
    rows.append([{"text": "🔙 Маски",              "callback_data": "menu_masks"}])
    return {"inline_keyboard": rows}

def kb_stats_menu() -> dict:
    top = sorted(process_stats.items(), key=lambda x: len(x[1]), reverse=True)[:5]
    rows = [[{"text": button_text(f"📊 {n} ({len(v)} событий)"), "callback_data": f"top:stats:{name_id(n)}"}]
            for n, v in top]
    rows += [
        [{"text": "📈 Общая сводка",      "callback_data": "stats_total"}],
        [{"text": "🗑 Очистить статистику","callback_data": "stats_clear"}],
        [{"text": "🔙 Главное меню",       "callback_data": "menu_main"}],
    ]
    return {"inline_keyboard": rows}

def kb_help() -> dict:
    return {"inline_keyboard": [
        [{"text": "📖 Команды",           "callback_data": "help_cmds"}],
        [{"text": "⚙️ Фильтры и режимы", "callback_data": "help_filters"}],
        [{"text": "📊 Статистика",        "callback_data": "help_stats"}],
        [{"text": "🔧 Списки и маски",    "callback_data": "help_lists"}],
        [{"text": "🔙 Главное меню",      "callback_data": "menu_main"}],
    ]}

NOISE_MASKS = ("kworker", "^netdata$", r"\.plugin$")


def noise_row():
    return [{"text": "Убрать шум", "callback_data": "noise"}]


def ssh_noise_file():
    return str(Path(IGNORED_FILE).with_name("ssh_noise.json"))


def remove_noise():
    added, existing = [], []
    for kind, rules, target, path in (
        ("маска", NOISE_MASKS, ignored_masks, IGNORED_MASKS_FILE),
        ("имя", ("sessionclean",), ignored_procs, IGNORED_FILE),
    ):
        for value in rules:
            bucket = existing if value in target else added
            bucket.append(f"• {kind} <code>{value}</code>")
        if not target.issuperset(rules):
            _save(path, sorted(target.union(rules)))
            target.update(rules)
    enabled = _load(ssh_noise_file(), False) is True
    if not enabled:
        _save(ssh_noise_file(), True)
    (existing if enabled else added).append("• SSH: только подтверждённые входы")
    return "\n".join([
        "Убрал шум.", "Добавлено:", *(added or ["—"]),
        "Уже было:", *(existing or ["—"]),
        "Показываю только подтверждённые входы SSH. Не добавляю в игнор: sftp-server, bash, sh, python3, acme.sh, systemd-timedated.",
        "Список общий для всех, кто получает уведомления этого бота.",
    ])


def button_text(label):
    return " ".join(label.splitlines())[:64]


def name_id(name):
    return hashlib.sha256(name.encode()).hexdigest()[:20]


def kb_process(name: str, compact=False, scenario=None) -> dict:
    key = name_id(name)
    prefix = _make_prefix(name)
    actions = [("hide", f"Скрыть имя: {name}"),
               ("show", f"В белый список: {name}")]
    if prefix != name and re.fullmatch(r"[A-Za-z0-9_]{4,35}", prefix):
        actions.extend([("hide_mask", f"Скрыть всё, где есть: {prefix}"),
                        ("show_mask", f"В белый список всё, где есть: {prefix}")])
    actions.append(("stats", f"Статистика: {name}"))
    rows = [[{"text": button_text(label), "callback_data": f"card:{action}:{key}"}]
            for action, label in actions]
    if scenario == "netdata_qos":
        rows.insert(0, scenario_button(False))
    rows.append(noise_row())
    rows.append([{"text": "🏠 Главное меню", "callback_data": "menu_open"}])
    return {"inline_keyboard": rows}


def kb_process_compact(name: str, scenario=None) -> dict:
    return kb_process(name, compact=True, scenario=scenario)


def card_action(data, message):
    # Telegram передаёт смещения форматирования в кодовых единицах UTF-16.
    _, action, key = data.split(":", 2)
    raw = message.get("text", "").encode("utf-16-le")
    for entity in message.get("entities", []):
        if entity["type"] != "bold":
            continue
        start = 2 * entity["offset"]
        name = raw[start:start + 2 * entity["length"]].decode("utf-16-le")
        if name_id(name) != key:
            continue
        prefix = _make_prefix(name)
        actions = {"hide": "add_ignored_" + name, "show": "add_whitelist_" + name,
                   "stats": "pstat_" + name}
        if prefix != name and re.fullmatch(r"[A-Za-z0-9_]{4,35}", prefix):
            actions.update(hide_mask="add_imask_" + prefix, show_mask="add_wmask_" + prefix)
        return actions.get(action)
    return None


def kb_status() -> dict:
    return {"inline_keyboard": [[
        {"text": "🔄 Обновить", "callback_data": "sys_status"},
        {"text": "🏠 Меню",     "callback_data": "menu_main"},
    ]]}

# ─────────────────────────────────────────────
#  ФОРМАТИРОВАНИЕ
# ─────────────────────────────────────────────
# Название даёт подсказку о назначении, но не подтверждает подлинность файла.
TASKS = {
    "sh": ("dash", "Командная оболочка. Задача неизвестна."),
    "acme.sh": ("bash", "Возможная проверка TLS-сертификатов. Сам скрипт не проверен."),
    "certbot": ("python3.11", "Работа с TLS-сертификатами. Сам скрипт не проверен."),
    "curl": ("curl", "Сетевой запрос. Адрес неизвестен."),
    "sleep": ("sleep", "Пауза в выполнении задачи."),
    "logrotate": ("logrotate", "Архивирование и смена журналов."),
    "invoke-rc.d": ("dash", "Управление службой. Сам скрипт не проверен."),
    "mandb": ("mandb", "Обновление индекса справки Linux."),
    "btop": ("btop", "Просмотр нагрузки и процессов сервера."),
}

PROCESS_GUIDE = {
    **{name: task[1] for name, task in TASKS.items()},
    "lightdm": "Управляет графическим входом и запускает рабочий стол.",
    "lightdm-gtk-greeter": "Показывает окно входа, где выбирают пользователя и вводят пароль.",
    "(sd-pam)": "Помогает systemd закрыть сеанс PAM после завершения службы.",
    "pulseaudio": "Управляет звуком приложений и выбором аудиоустройств.",
    "at-spi-bus-launcher": "Запускает канал связи приложений со средствами доступности.",
    "at-spi2-registryd": "Передаёт события интерфейса средствам доступности, например экранному диктору.",
    "systemd": "Запускает службы Linux и следит за их работой.",
    "sshd": "Принимает удалённые подключения по SSH.",
    "cron": "Запускает задачи по расписанию.",
    "crond": "Запускает задачи по расписанию.",
    "dbus-daemon": "Передаёт сообщения между приложениями и службами.",
    "nginx": "Обрабатывает веб-запросы или передаёт их другим приложениям.",
    "dockerd": "Управляет контейнерами Docker.",
    "containerd": "Управляет запуском и остановкой контейнеров.",
    "python3": "Выполняет код Python. Назначение зависит от скрипта.",
    "bash": "Выполняет команды пользователя или сценария оболочки.",
    "Xorg": "Обеспечивает работу графического интерфейса и устройств ввода.",
}

LOGIN_PROCESSES = ("lightdm", "lightdm-gtk-greeter", "(sd-pam)", "pulseaudio",
                   "at-spi-bus-launcher", "at-spi2-registryd")
DPKG_INFO = Path("/var/lib/dpkg/info")
_package_lock = Lock()
_package_index = {}
_index_time = None


def package_record(path):
    # Debian с объединённым /usr может записать /usr/lib/... как /lib/...
    global _index_time, _package_index
    with _package_lock:
        stamp = DPKG_INFO.stat().st_mtime_ns
        if stamp != _index_time:
            index = {}
            for manifest in DPKG_INFO.glob("*.md5sums"):
                with manifest.open(encoding="utf-8", errors="replace") as stream:
                    for line in stream:
                        checksum, sep, filename = line.rstrip("\n").partition("  ")
                        if sep and not filename.startswith(("usr/share/", "usr/include/", "usr/src/")):
                            index["/" + filename] = (manifest.stem, checksum)
            _package_index, _index_time = index, stamp
        record = _package_index.get(path)
        if not record and path.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/")):
            alias = path[4:]
            if alias in _package_index and os.path.samefile(alias, path):
                record = _package_index[alias]
        return record


def file_key(fd):
    st = os.fstat(fd)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


@lru_cache(maxsize=256)
def file_digest(fd, key):
    digest = hashlib.md5(usedforsecurity=False)
    with os.fdopen(fd, "rb", closefd=False) as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


VERIFIED_FILE = "✅ Контрольная сумма совпадает с локальной записью dpkg"


def verify_executable(pid, path):
    try:
        actual = f"/proc/{pid}/exe"
        if os.readlink(actual) != path or path.endswith(" (deleted)"):
            return "⚠️ Путь изменился или файл удалён"
        record = package_record(path)
        if not record:
            return "❔ В списках контрольных сумм Debian файла нет"
        package, expected = record
        label = f"Пакет · <code>{escape(package)}</code>\n"
        with open(actual, "rb") as stream:
            fd = stream.fileno()
            key = file_key(fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode) or key[2] > 128 * 1024**2:
                return label + "❔ Проверка пропущена (тип или размер файла)"
            checksum = file_digest(fd, key)
            if file_key(fd) != key:
                return label + "⚠️ Файл изменился во время проверки"
            if checksum != expected:
                return label + "⚠️ Файл отличается от версии из пакета"
            return label + VERIFIED_FILE
    except (OSError, ValueError):
        return "❔ Процесс завершился или данные для проверки недоступны"


def check_login():
    lines = ["<b>Проверка экрана входа и его служб</b>"]
    results = defaultdict(set)
    for proc in psutil.process_iter():
        try:
            name = proc.name()
            if name in LOGIN_PROCESSES:
                results[name].add(verify_executable(proc.pid, proc.exe()))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    for name in LOGIN_PROCESSES:
        status = "\n".join(sorted(results[name])) or "Не запущен или недоступен"
        lines.append(f"<b>{name}</b> · {PROCESS_GUIDE[name]}\n{status}")
    lines.append("Сравнение с локальными данными dpkg проверяет файл программы. "
                 "Скрипты, настройки и поведение не проверяются.")
    return "\n\n".join(lines)


def process_hint(info: Dict) -> str:
    name, path = info["name"], info["exe"]
    description = PROCESS_GUIDE.get(name, "В справочнике нет описания. Уточните, какая служба запустила файл.")
    binary = "systemd" if name == "(sd-pam)" else name
    if name in TASKS and path in ("/usr/bin/" + TASKS[name][0], "/usr/sbin/" + TASKS[name][0]):
        return description
    if not path or path == "N/A":
        label = "❔ Путь недоступен"
    elif path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        label = "⚠️ Проверьте запуск из временной папки"
    elif name not in PROCESS_GUIDE:
        label = "❔ Имени нет в справочнике бота"
    elif path.rsplit("/", 1)[-1] != binary:
        label = "⚠️ Имя процесса отличается от имени файла"
    elif not path.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/",
                              "/bin/", "/sbin/", "/lib/", "/lib64/")):
        label = "⚠️ Проверьте расположение файла"
    else:
        label = "ℹ️ Знакомое имя в системной папке"
    if info.get("ssh_result") == "accepted":
        description = "🔑 SSH принял данные для входа. Пользователь ниже — владелец процесса."
    elif info.get("ssh_result") == "unknown":
        description = "❔ Подключение SSH. Результат входа не удалось подтвердить."
    note = SCENARIO_TEXT.get(info.get("scenario"))
    return f"{description}\n<i>{label}</i>" + ("\n" + note if note else "")

QOS_SCRIPT = "/usr/lib/netdata/plugins.d/tc-qos-helper.sh"
SCENARIO_TEXT = {
    "netdata_qos": "✅ Netdata собирает статистику сетевого трафика. Скрипт tc-qos-helper.sh, Bash и Netdata сверены с пакетами Debian.",
    "unverified_qos": "⚠️ Запуск tc-qos-helper.sh не прошёл все проверки. Проверьте владельца, родительский процесс и файлы.",
    "temporary_script": "⚠️ Bash запустил сценарий из временного каталога. Проверьте источник запуска.",
}


def matches_package(pid, descriptor, path, package):
    actual = f"/proc/{pid}/{descriptor}"
    if os.readlink(actual) != path:
        return False
    record = package_record(path)
    if not record or record[0].split(":")[0] != package:
        return False
    with open(actual, "rb") as stream:
        fd = stream.fileno()
        key = file_key(fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode) or key[2] > 128 * 1024**2:
            return False
        return (os.path.samestat(os.fstat(fd), os.stat(path))
                and file_digest(fd, key) == record[1] and key == file_key(fd))


def bash_scenario(proc):
    # Аргументы остаются в памяти только на время проверки.
    fallback = None
    try:
        args = proc.cmdline()
        if len(args) < 2:
            return None
        if args[1] != QOS_SCRIPT:
            if args[1].startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
                return "temporary_script"
            return None
        fallback = "unverified_qos"
        if (proc.username() != "netdata" or proc.exe() != "/usr/bin/bash"
                or args[0] not in ("bash", "/bin/bash", "/usr/bin/bash")
                or not (len(args) == 2 or (len(args) == 3 and args[2].isascii() and args[2].isdigit()))):
            return fallback
        parent = proc.parent()
        if (parent and parent.username() == "netdata"
                and matches_package(parent.pid, "exe", "/usr/sbin/netdata", "netdata-core")
                and matches_package(proc.pid, "exe", "/usr/bin/bash", "bash")
                and matches_package(proc.pid, "fd/255", QOS_SCRIPT, "netdata-plugins-bash")
                and proc.is_running()):
            return "netdata_qos"
    except (OSError, ValueError, psutil.Error):
        pass
    return fallback


def scenario_button(hidden):
    if hidden:
        return [{"text": "Показывать этот сценарий", "callback_data": "qos_show"}]
    return [{"text": "Скрыть только этот сценарий", "callback_data": "qos_hide"}]


def scenario_report(cid):
    hidden = get_settings(cid).get("hide_netdata_qos", True)
    count = 0
    failed = 0
    for proc in psutil.process_iter():
        try:
            if proc.name() == "bash":
                result = bash_scenario(proc)
                count += result == "netdata_qos"
                failed += result == "unverified_qos"
        except psutil.Error:
            continue
    status = "скрыты" if hidden else "проходят через обычные фильтры"
    text = (f"<b>Netdata · tc-qos-helper.sh</b>\n"
            "Скрипт собирает статистику сетевого трафика.\n"
            f"Сейчас подтверждено запусков: {count}. Не прошли проверку: {failed}.\n\n"
            f"В этом чате новые подтверждённые запуски {status}. "
            "Остальные запуски Bash обрабатываются отдельно. "
            "Переключатель не перезапускает процессы.")
    return text, {"inline_keyboard": [scenario_button(hidden),
                    [{"text": "🏠 Главное меню", "callback_data": "menu_main"}]]}


def fmt_process(info: Dict, count: int = 1) -> str:
    if info.get("ssh_result") == "accepted":
        detail = info.get("ssh_detail", "Нет данных об учётной записи и IP")
        return (f"🔑 <b>sshd</b> · Успешный вход по SSH\n{escape(detail)}\n"
                f"Запуск sshd · {info['create_time']} (сервер) · PID {info['pid']}")
    title = escape(info["name"])
    repeat = f" × {count} (показан один)" if count > 1 else ""
    path = escape((info["exe"] or "N/A")[:240])
    return (
        f"🔔 <b>{title}</b>{repeat}\n"
        f"{process_hint(info)}\n"
        f"Файл · <code>{path}</code>\n"
        f"{info.get('verification', 'Проверка не выполнялась')}\n"
        f"Пользователь · <code>{escape(info['username'][:100])}</code> · PID {info['pid']}\n"
        f"Запуск · {info['create_time']}\n"
        f"Процессор {info['cpu']:.1f}% · Память {info['memory_mb']} МиБ"
    )

def process_groups(procs: List[Dict]) -> list:
    groups = defaultdict(list)
    for proc in procs:
        groups[proc["name"], proc["exe"], proc["username"], proc.get("verification"), proc.get("scenario"), proc.get("ssh_result")].append(proc)
    return list(groups.values())

def send_batch(cid, procs):
    summary = []
    for group in process_groups(procs):
        proc = group[0]
        name = proc["name"]
        if proc.get("ssh_result") == "accepted":
            for event in group:
                send_message(cid, fmt_process(event), markup=kb_process_compact(name))
        elif (name in TASKS and not proc.get("scenario")
              and proc["exe"] in ("/usr/bin/" + TASKS[name][0], "/usr/sbin/" + TASKS[name][0])
              and proc.get("verification", "").endswith(VERIFIED_FILE)):
            summary.append(group)
        else:
            send_message(cid, fmt_process(proc, len(group)),
                         markup=kb_process(name, scenario=proc.get("scenario")))
    for start in range(0, len(summary), 8):
        batch = summary[start:start + 8]
        lines = ["Запуски за период · время сервера"]
        rows = []
        for group in batch:
            proc = group[0]
            name = proc["name"]
            lines.append(f"{proc['create_time']} · <b>{name}</b> × {len(group)} · "
                         f"{escape(proc['username'][:100])} · PID {proc['pid']} (первый)\n"
                         f"{TASKS[name][1]} Файл · {proc['exe']}")
            rows.append([{"text": "Статистика · " + name, "callback_data": "card:stats:" + name_id(name)}])
        lines.append("Файлы совпадают с данными dpkg. Связь между запусками не установлена.")
        rows.append([{"text": "🏠 Главное меню", "callback_data": "menu_open"}])
        send_message(cid, "\n\n".join(lines), markup={"inline_keyboard": rows})


def public_addresses():
    addresses = set()
    try:
        for entries in psutil.net_if_addrs().values():
            for entry in entries:
                if entry.family not in (socket.AF_INET, socket.AF_INET6):
                    continue
                try:
                    addr = ipaddress.ip_address(entry.address.split("%")[0])
                except ValueError:
                    continue
                if addr.is_global and not addr.is_multicast:
                    addresses.add(addr)
    except OSError:
        return "недоступен"
    ordered = sorted(addresses, key=lambda a: (a.version, int(a)))
    return ", ".join(f"<code>{a}</code>" for a in ordered[:8]) or "не найден на интерфейсах"


def fmt_system_status() -> str:
    mem  = psutil.virtual_memory()
    swap = psutil.swap_memory()
    cpu  = psutil.cpu_percent(interval=0.5)
    disk = psutil.disk_usage("/")

    ports = []
    try:
        seen = set()
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "LISTEN" and conn.laddr:
                key = (conn.laddr.port, "TCP")
                if key not in seen:
                    seen.add(key)
                    pname = "?"
                    try:
                        if conn.pid:
                            pname = psutil.Process(conn.pid).name()
                    except Exception:
                        pass
                    ports.append(f"  TCP:{conn.laddr.port} → {escape(pname)}")
    except Exception:
        pass
    ports_str = "\n".join(sorted(ports[:25])) or "  нет"

    return (
        f"📊 <b>Статус системы</b>  <i>{datetime.now().strftime('%H:%M:%S')}</i>\n\n"
        f"Сервер · <code>{escape(socket.gethostname())}</code>\n"
        f"Внешний IP · {public_addresses()}\n\n"
        f"🖥 <b>CPU:</b> {cpu:.1f}%\n\n"
        f"💾 <b>RAM:</b> {mem.used/1024**3:.1f} / {mem.total/1024**3:.1f} GB ({mem.percent}%)\n"
        f"🔄 <b>Swap:</b> {swap.used/1024**3:.1f} / {swap.total/1024**3:.1f} GB ({swap.percent}%)\n\n"
        f"💿 <b>Диск /:</b> {disk.used/1024**3:.1f} / {disk.total/1024**3:.1f} GB ({disk.percent}%)\n\n"
        f"🔌 <b>Открытые порты (TCP LISTEN):</b>\n{ports_str}"
    )

def fmt_stats_total() -> str:
    total  = sum(len(v) for v in process_stats.values())
    unique = len(process_stats)
    top    = sorted(process_stats.items(), key=lambda x: len(x[1]), reverse=True)[:10]
    lines  = [f"📈 <b>Общая статистика</b>\n",
              f"Всего событий: <b>{total}</b>",
              f"Уникальных процессов: <b>{unique}</b>\n",
              "<b>Топ-10:</b>"]
    for i, (name, stats) in enumerate(top, 1):
        lines.append(f"{i}. <code>{escape(name)}</code> — {len(stats)}")
    return "\n".join(lines)

def fmt_proc_stats(name: str) -> str:
    stats = process_stats.get(name, [])
    if not stats:
        return f"📊 Нет статистики для <code>{escape(name)}</code>"
    last  = stats[-1]
    lines = [
        f"📊 <b>Статистика: {escape(name)}</b>\n",
        f"Всего событий: <b>{len(stats)}</b>",
        f"Первый раз: {stats[0]['ts'][:16]}",
        f"Последний раз: {last['ts'][:16]}\n",
        f"Последнее: CPU {last['cpu']:.1f}%  RAM {last['mem']}MB  PID {last['pid']}",
    ]
    if len(stats) >= 2:
        cpus = [s["cpu"] for s in stats[-20:]]
        lines.append(f"Среднее CPU (посл.20): {sum(cpus)/len(cpus):.1f}%")
    return "\n".join(lines)

def fmt_masks(mask_type: str) -> str:
    masks = sorted(ignored_masks if mask_type == "ignored" else whitelist_masks)
    label = "🔇 Маски игнора" if mask_type == "ignored" else "✅ Маски белого списка"
    cmd   = "/imask" if mask_type == "ignored" else "/wmask"
    if not masks:
        return f"<b>{label}</b>\n\nСписок пуст.\nДобавить: <code>{cmd} runc</code>"
    lines = [f"<b>{label}</b>  ({len(masks)} шт.)\n"]
    for m in masks:
        lines.append(f"• <code>{escape(m)}</code>")
    lines.append(f"\nДобавить: <code>{cmd} имя_или_regex</code>")
    return "\n".join(lines)

# ─────────────────────────────────────────────
#  ЛОГИКА ПРОЦЕССОВ
# ─────────────────────────────────────────────
CERTIFICATE_JOBS = _load(os.path.join(BASE_DIR, "certificate_jobs.json"), {})


def scheduled_certificate_check(proc):
    """Match explicitly configured renewal jobs only. Missing evidence keeps notifications enabled."""
    paths = {"sh": "/usr/bin/dash", "acme.sh": "/usr/bin/bash",
             "bash": "/usr/bin/bash", "curl": "/usr/bin/curl",
             "sleep": "/usr/bin/sleep", "certbot": "/usr/bin/python3.11"}
    if not isinstance(CERTIFICATE_JOBS, dict) or not CERTIFICATE_JOBS:
        return False
    try:
        if proc.name() not in paths or proc.exe() != paths[proc.name()] or proc.username() != "root":
            return False
        if proc.name() == "certbot":
            job = CERTIFICATE_JOBS["certbot"]
            cert = job["script"]
            return (proc.cmdline() == [job["python"], cert, "renew", *job["args"]]
                    and "0::/system.slice/" + job["unit"] in
                    Path(f"/proc/{proc.pid}/cgroup").read_text().splitlines()
                    and hashlib.sha256(Path(cert).read_bytes()).hexdigest() == job["sha256"])
        job = CERTIFICATE_JOBS["acme"]
        home = job["home"]
        acme = home + "/acme.sh"
        cron = job["cron"]
        node = proc
        matched = False
        for depth in range(10):
            if not node or node.username() != "root":
                return False
            args = node.cmdline()
            if node.exe() == "/usr/bin/dash" and args == ["/bin/sh", "-c", cron]:
                parent = node.parent()
                return bool((matched or depth == 0) and parent and parent.exe() == "/usr/sbin/cron"
                            and parent.username() == "root" and
                            hashlib.sha256(Path(acme).read_bytes()).hexdigest()
                            == job["sha256"])
            if node.exe() == "/usr/bin/bash" and args == ["/usr/bin/bash", acme, "--cron", "--home", home]:
                matched = True
            node = node.parent()
    except (OSError, psutil.Error, ValueError, KeyError, TypeError):
        pass
    return False


def get_proc_info(proc: psutil.Process) -> Optional[Dict]:
    try:
        with proc.oneshot():
            name = proc.name()
            return {
                "ssh_parent": proc.ppid() if name == "sshd" else None,
                "ssh_start": proc.create_time() if name == "sshd" else None,
                "scenario": bash_scenario(proc) if name == "bash" else None,
                "certificate_job": scheduled_certificate_check(proc),
                "pid":        proc.pid,
                "name":       name,
                "exe":        proc.exe() or "N/A",
                "username":   proc.username(),
                "create_time":datetime.fromtimestamp(proc.create_time()).strftime("%Y-%m-%d %H:%M:%S"),
                "status":     proc.status(),
                "cpu":        proc.cpu_percent(interval=0.1),
                "memory_mb":  round(proc.memory_info().rss / 1024**2, 1),
            }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None

def should_notify(info: Dict, cid: str) -> bool:
    if info.get("certificate_job"):
        return False
    s    = get_settings(cid)
    name = info["name"]

    if name == "bash" and info.get("scenario") == "netdata_qos" and s.get("hide_netdata_qos", True):
        return False
    if info["cpu"] < s["min_cpu_percent"]:
        return False
    if info["memory_mb"] < s["min_memory_mb"]:
        return False

    mode   = s["mode"]
    # FIX: используем _mask_match вместо startswith — поддержка runc:[2:INIT] и подобных
    in_wl  = name in whitelist_procs or _mask_match(name, whitelist_masks)
    in_bl  = name in ignored_procs   or _mask_match(name, ignored_masks)
    in_sys = name in DEFAULT_SYSTEM and s["ignore_system"]

    if mode == "whitelist":
        return in_wl
    elif mode == "blacklist":
        return not in_bl and not in_sys
    elif mode == "smart":
        if in_wl:
            return True
        return not in_bl and not in_sys
    return True

def is_quiet(cid: str) -> bool:
    s = get_settings(cid)
    if not s["quiet_hours_enabled"]:
        return False
    now   = datetime.now().time()
    start = datetime.strptime(s["quiet_hours_start"], "%H:%M").time()
    end   = datetime.strptime(s["quiet_hours_end"],   "%H:%M").time()
    # FIX: корректная обработка ночного диапазона (start > end, например 22:00–08:00)
    if start > end:
        return now >= start or now <= end
    return start <= now <= end

def record_stat(info: Dict) -> None:
    name = info["name"]
    process_stats[name].append({
        "ts":  info["create_time"],
        "pid": info["pid"],
        "cpu": info["cpu"],
        "mem": info["memory_mb"],
        "usr": info["username"],
    })
    if len(process_stats[name]) > 2000:
        process_stats[name] = process_stats[name][-2000:]

# ─────────────────────────────────────────────
#  ОБРАБОТЧИКИ КОМАНД
# ─────────────────────────────────────────────
def cmd_start(cid: str, username: str) -> None:
    blocked_chats.discard(cid)
    if cid not in active_users:
        active_users.add(cid)
        user_settings[cid] = DEFAULT_SETTINGS.copy()
        save_all()
    log.info("User %s (%s) started", username, cid)
    send_message(cid,
        "✅ <b>Process Monitor Pro</b> — активирован!\n\n"
        "🔔 Уведомления о новых процессах включены.\n"
        "Используй кнопки меню для управления.",
        markup=kb_main())

def cmd_stop(cid: str) -> None:
    active_users.discard(cid)
    save_all()
    send_message(cid, "👋 Уведомления отключены.\nНапиши /start чтобы включить снова.")

def cmd_status(cid: str) -> None:
    send_message(cid, fmt_system_status(), markup=kb_status())

def cmd_help(cid: str) -> None:
    send_message(cid, "❓ <b>Помощь</b>\n\nВыберите раздел:", markup=kb_help())

def cmd_settings(cid: str) -> None:
    send_message(cid, "⚙️ <b>Настройки мониторинга</b>", markup=kb_settings(cid))

def cmd_list(cid: str, list_type: str = "ignored") -> None:
    items = sorted(ignored_procs if list_type == "ignored" else whitelist_procs)
    PER   = 8
    total = max(1, (len(items) + PER - 1) // PER)
    title = "🚫 Игнорируемые" if list_type == "ignored" else "⭐ Белый список"
    send_message(cid,
        f"<b>{title}</b>  (стр. 1/{total}, всего {len(items)})",
        markup=kb_list_page(list_type, 0, total, items))

def cmd_quiet(cid: str, arg: str) -> None:
    if arg == "off":
        get_settings(cid)["quiet_hours_enabled"] = False
        _save(SETTINGS_FILE, user_settings)
        send_message(cid, "🔊 Тихие часы отключены.", markup=kb_settings(cid))
        return
    try:
        start, end = arg.split("-")
        datetime.strptime(start, "%H:%M")
        datetime.strptime(end,   "%H:%M")
        s = get_settings(cid)
        s["quiet_hours_start"]   = start
        s["quiet_hours_end"]     = end
        s["quiet_hours_enabled"] = True
        _save(SETTINGS_FILE, user_settings)
        send_message(cid, f"🔇 Тихие часы установлены: {start}–{end}", markup=kb_settings(cid))
    except Exception:
        send_message(cid, "❌ Формат: <code>/quiet 22:00-08:00</code> или <code>/quiet off</code>")

def cmd_setcpu(cid: str, val: str) -> None:
    try:
        get_settings(cid)["min_cpu_percent"] = float(val)
        _save(SETTINGS_FILE, user_settings)
        send_message(cid, f"✅ CPU порог: {val}%", markup=kb_settings(cid))
    except Exception:
        send_message(cid, "❌ Пример: <code>/setcpu 5</code>")

def cmd_setram(cid: str, val: str) -> None:
    try:
        get_settings(cid)["min_memory_mb"] = float(val)
        _save(SETTINGS_FILE, user_settings)
        send_message(cid, f"✅ RAM порог: {val} MB", markup=kb_settings(cid))
    except Exception:
        send_message(cid, "❌ Пример: <code>/setram 100</code>")

def cmd_history(cid: str, proc_name: str) -> None:
    stats = process_stats.get(proc_name, [])
    if not stats:
        send_message(cid, f"📊 Нет истории для <code>{proc_name}</code>")
        return
    last20 = stats[-20:]
    lines  = [f"📊 <b>История {proc_name}</b>  ({len(stats)} событий)\n"]
    for s in last20:
        lines.append(f"• {s['ts'][:16]}  CPU {s['cpu']:.1f}%  RAM {s['mem']}MB")
    send_message(cid, "\n".join(lines))

def cmd_imask(cid: str, arg: str) -> None:
    if arg:
        ignored_masks.add(arg)
        _save(IGNORED_MASKS_FILE, list(ignored_masks))
        send_message(cid, f"🔇 Маска <code>{arg}</code> добавлена в игнорируемые\n"
                          f"💡 Поддерживается regex. Пример: <code>runc</code> поймает <code>runc:[2:INIT]</code>")
    else:
        masks = sorted(ignored_masks)
        PER   = 8
        total = max(1, (len(masks) + PER - 1) // PER)
        send_message(cid, fmt_masks("ignored"),
                     markup=kb_masks_page("ignored", 0, total, masks))

def cmd_wmask(cid: str, arg: str) -> None:
    if arg:
        whitelist_masks.add(arg)
        _save(WHITELIST_MASKS_FILE, list(whitelist_masks))
        send_message(cid, f"✅ Маска <code>{arg}</code> добавлена в белый список\n"
                          f"💡 Поддерживается regex. Пример: <code>myapp</code> поймает <code>myapp-worker</code>")
    else:
        masks = sorted(whitelist_masks)
        PER   = 8
        total = max(1, (len(masks) + PER - 1) // PER)
        send_message(cid, fmt_masks("whitelist"),
                     markup=kb_masks_page("whitelist", 0, total, masks))

def handle_command(msg: dict) -> None:
    text  = msg.get("text", "").strip()
    cid   = str(msg["chat"]["id"])
    uname = msg.get("from", {}).get("username", "unknown")

    parts = text.split(maxsplit=1)
    cmd   = parts[0].lower().split("@")[0]
    arg   = parts[1].strip() if len(parts) > 1 else ""

    log.info("CMD '%s' arg='%s' from @%s (%s)", cmd, arg, uname, cid)

    if cmd == "/start":
        cmd_start(cid, uname)
    elif cmd == "/stop":
        cmd_stop(cid)
    elif cmd == "/about":
        send_message(cid, about_text(), markup=kb_about())
    elif cmd == "/menu":
        send_message(cid, "🏠 <b>Главное меню</b>", markup=kb_main())
    elif cmd == "/scenario":
        if cid in active_users:
            report, keyboard = scenario_report(cid)
            send_message(cid, report, markup=keyboard)
        else:
            send_message(cid, "Сначала отправьте /start.")
    elif cmd == "/check":
        if cid in active_users:
            send_message(cid, check_login(), markup=kb_main())
        else:
            send_message(cid, "Сначала активируйте бота командой /start.")
    elif cmd in ("/status", "/stat"):
        cmd_status(cid)
    elif cmd == "/help":
        cmd_help(cid)
    elif cmd in ("/settings", "/config"):
        cmd_settings(cid)
    elif cmd == "/list":
        cmd_list(cid, "ignored")
    elif cmd == "/whitelist":
        cmd_list(cid, "whitelist")
    elif cmd == "/quiet":
        if arg:
            cmd_quiet(cid, arg)
        else:
            send_message(cid, "Пример: <code>/quiet 22:00-08:00</code> или <code>/quiet off</code>")
    elif cmd == "/setcpu":
        cmd_setcpu(cid, arg)
    elif cmd == "/setram":
        cmd_setram(cid, arg)
    elif cmd == "/history":
        if arg:
            cmd_history(cid, arg)
        else:
            send_message(cid, "Пример: <code>/history python3</code>")
    elif cmd == "/imask":
        cmd_imask(cid, arg)
    elif cmd == "/wmask":
        cmd_wmask(cid, arg)
    elif cid not in active_users:
        send_message(cid, "⚠️ Напиши /start для активации бота.")
    else:
        send_message(cid,
            "❓ Неизвестная команда.\n\nДоступные:\n"
            "/start /stop /menu /about /scenario /status /check /help /settings\n"
            "/list /whitelist /imask /wmask\n"
            "/quiet /setcpu /setram /history",
            markup=kb_main())

# ─────────────────────────────────────────────
#  ОБРАБОТЧИКИ CALLBACK
# ─────────────────────────────────────────────
def handle_callback(cq: dict) -> None:
    cd      = cq.get("data", "")
    chat_id = str(cq["message"]["chat"]["id"])
    mid     = cq["message"]["message_id"]
    cb_id   = cq["id"]
    if cd.startswith("update:"):
        if (cq["message"]["chat"].get("type") != "private"
                or not re.fullmatch(r"[1-9][0-9]{0,18}", chat_id)
                or str(cq.get("from", {}).get("id")) != chat_id
                or str(_load(ADMIN_FILE, "")) != chat_id):
            answer_callback(cb_id, "Только в личном чате администратора из update_admin.json")
            return
        answer_callback(cb_id, "Проверяю версию…")
        try:
            update_action(chat_id, mid, cd)
        except Exception as exc:
            log.error("Ошибка обновления: %s", type(exc).__name__)
            send_message(chat_id, "Не удалось обновить бота. Проверьте журнал и /about.")
        return
    answer_text = ""
    try:
        if cd.startswith("card:"):
            cd = card_action(cd, cq["message"])
            if not cd:
                answer_text = "Карточка недоступна. Откройте новое уведомление."
                return
        _dispatch_callback(cd, chat_id, mid)
    except Exception as e:
        log.error("Callback dispatch error: %s", e)
        answer_text = "⚠️ Ошибка обработки"
    finally:
        answer_callback(cb_id, answer_text)

def _dispatch_callback(cd: str, cid: str, mid: int) -> None:

    # ─── навигация по меню ───
    if cd.startswith(("del:", "top:", "maskdel:")):
        action, kind, key = cd.split(":", 2)
        if action == "top":
            source = process_stats
        elif action == "maskdel":
            source = ignored_masks if kind == "ignored" else whitelist_masks
        else:
            source = ignored_procs if kind == "ignored" else whitelist_procs
        item = next((n for n in list(source) if name_id(n) == key), None)
        if item is None:
            return
        prefix = {"top": "pstat_", "del": f"rm_{kind}_", "maskdel": f"rmmask_{kind}_"}
        cd = prefix[action] + item
    if cd == "menu_open":
        send_message(cid, "🏠 <b>Главное меню</b>", markup=kb_main())
    elif cd == "menu_main":
        send_message(cid, "🏠 <b>Главное меню</b>", markup=kb_main(), edit_id=mid)

    elif cd in ("scenario", "qos_hide", "qos_show"):
        if cid not in active_users:
            send_message(cid, "Сначала отправьте /start.")
            return
        if cd != "scenario":
            get_settings(cid)["hide_netdata_qos"] = cd == "qos_hide"
            _save(SETTINGS_FILE, user_settings)
        report, keyboard = scenario_report(cid)
        send_message(cid, report, markup=keyboard)
    elif cd == "noise":
        send_message(cid, remove_noise())
    elif cd == "menu_about":
        send_message(cid, about_text(), markup=kb_about(), edit_id=mid)
    elif cd == "check_login" and cid in active_users:
        send_message(cid, check_login(), markup=kb_main())
    elif cd == "menu_settings":
        send_message(cid, "⚙️ <b>Настройки мониторинга</b>",
                     markup=kb_settings(cid), edit_id=mid)

    elif cd == "menu_quiet":
        s  = get_settings(cid)
        qh = f"{s['quiet_hours_start']}–{s['quiet_hours_end']}" if s["quiet_hours_enabled"] else "выкл"
        send_message(cid, f"🔇 <b>Тихие часы</b>  ({qh})",
                     markup=kb_quiet(cid), edit_id=mid)

    elif cd == "menu_lists":
        send_message(cid, "📋 <b>Управление списками</b>",
                     markup=kb_lists(), edit_id=mid)

    elif cd == "menu_masks":
        send_message(cid,
            "🎭 <b>Управление масками</b>\n\n"
            "Маски позволяют фильтровать процессы по части имени или regex.\n"
            "Например, маска <code>runc</code> поймает <code>runc:[2:INIT]</code>, "
            "<code>runc:[1:CHILD]</code> и любые другие.",
            markup=kb_masks(), edit_id=mid)

    elif cd == "menu_stats":
        send_message(cid, "📈 <b>Статистика процессов</b>",
                     markup=kb_stats_menu(), edit_id=mid)

    elif cd == "menu_export":
        send_message(cid,
            "📤 <b>Экспорт списков</b>\n\n"
            "Получи файлы со списками — удобно проанализировать что накопилось "
            "и решить какие процессы подозрительные.",
            markup=kb_export(), edit_id=mid)

    # ─── экспорт файлами ───
    elif cd.startswith("export_file_"):
        kind = cd[len("export_file_"):]
        now  = datetime.now().strftime("%Y%m%d_%H%M")
        ok   = False
        if kind == "ignored":
            data    = sorted(ignored_procs)
            content = json.dumps(data, ensure_ascii=False, indent=2)
            ok = send_document(cid, f"ignored_{now}.json", content,
                          caption=f"🚫 Игнорируемые процессы ({len(data)} шт)")
        elif kind == "whitelist":
            data    = sorted(whitelist_procs)
            content = json.dumps(data, ensure_ascii=False, indent=2)
            ok = send_document(cid, f"whitelist_{now}.json", content,
                          caption=f"⭐ Белый список ({len(data)} шт)")
        elif kind == "imasks":
            data    = sorted(ignored_masks)
            content = json.dumps(data, ensure_ascii=False, indent=2)
            ok = send_document(cid, f"ignored_masks_{now}.json", content,
                          caption=f"🔇 Маски игнора ({len(data)} шт)")
        elif kind == "wmasks":
            data    = sorted(whitelist_masks)
            content = json.dumps(data, ensure_ascii=False, indent=2)
            ok = send_document(cid, f"whitelist_masks_{now}.json", content,
                          caption=f"✅ Маски вайтлиста ({len(data)} шт)")
        elif kind == "all":
            bundle = {
                "ignored_processes":   sorted(ignored_procs),
                "whitelist_processes": sorted(whitelist_procs),
                "ignored_masks":       sorted(ignored_masks),
                "whitelist_masks":     sorted(whitelist_masks),
                "exported_at":         datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            content = json.dumps(bundle, ensure_ascii=False, indent=2)
            total   = sum(len(v) for v in bundle.values() if isinstance(v, list))
            ok = send_document(cid, f"all_lists_{now}.json", content,
                          caption=f"📦 Все списки ({total} записей)")
        if not ok:
            send_message(cid, "❌ Не удалось отправить файл. Проверь лог: tail -20 /root/Desktop/process-monitor/monitor.log",
                         markup=kb_export())

    elif cd == "menu_help":
        send_message(cid, "❓ <b>Помощь и документация</b>\n\nВыберите раздел:",
                     markup=kb_help(), edit_id=mid)

    # ─── системный статус ───
    elif cd == "sys_status":
        send_message(cid, fmt_system_status(), markup=kb_status(), edit_id=mid)

    # ─── переключатели настроек ───
    elif cd == "toggle_mode":
        s      = get_settings(cid)
        modes  = ["blacklist", "whitelist", "smart"]
        s["mode"] = modes[(modes.index(s["mode"]) + 1) % 3]
        _save(SETTINGS_FILE, user_settings)
        send_message(cid, f"✅ Режим изменён: <b>{s['mode']}</b>",
                     markup=kb_settings(cid), edit_id=mid)

    elif cd == "toggle_group":
        s = get_settings(cid)
        s["group_notifications"] = not s["group_notifications"]
        _save(SETTINGS_FILE, user_settings)
        send_message(cid, "✅ Группировка уведомлений изменена",
                     markup=kb_settings(cid), edit_id=mid)

    elif cd == "toggle_system":
        s = get_settings(cid)
        s["ignore_system"] = not s["ignore_system"]
        _save(SETTINGS_FILE, user_settings)
        send_message(cid, "✅ Фильтр системных процессов изменён",
                     markup=kb_settings(cid), edit_id=mid)

    elif cd == "toggle_stats":
        s = get_settings(cid)
        s["track_stats"] = not s["track_stats"]
        _save(SETTINGS_FILE, user_settings)
        send_message(cid, "✅ Сбор статистики изменён",
                     markup=kb_settings(cid), edit_id=mid)

    elif cd == "toggle_quiet":
        s = get_settings(cid)
        s["quiet_hours_enabled"] = not s["quiet_hours_enabled"]
        _save(SETTINGS_FILE, user_settings)
        send_message(cid, "✅ Тихие часы изменены",
                     markup=kb_quiet(cid), edit_id=mid)

    elif cd in ("set_cpu", "hint_quiet", "set_ram"):
        hints = {
            "set_cpu":    "Введите CPU порог командой:\n<code>/setcpu 5</code>",
            "set_ram":    "Введите RAM порог командой:\n<code>/setram 100</code>",
            "hint_quiet": "Установите тихие часы:\n<code>/quiet 22:00-08:00</code>\nОтключить: <code>/quiet off</code>",
        }
        send_message(cid, hints[cd], edit_id=mid)

    # ─── отключение уведомлений ───
    elif cd == "do_stop":
        active_users.discard(cid)
        save_all()
        send_message(cid, "🔕 Уведомления отключены.\n/start чтобы включить.", edit_id=mid)

    # ─── просмотр списков с пагинацией ───
    elif cd.startswith("list_"):
        parts = cd.split("_", 2)
        if len(parts) == 3:
            ltype, page = parts[1], int(parts[2])
            items = sorted(ignored_procs if ltype == "ignored" else whitelist_procs)
            PER   = 8
            total = max(1, (len(items) + PER - 1) // PER)
            title = "🚫 Игнорируемые" if ltype == "ignored" else "⭐ Белый список"
            send_message(cid,
                f"<b>{title}</b>  (стр. {page+1}/{total}, всего {len(items)})",
                markup=kb_list_page(ltype, page, total, items), edit_id=mid)

    # ─── просмотр масок с пагинацией ───
    elif cd.startswith("masks_"):
        parts = cd.split("_", 2)
        if len(parts) == 3:
            mtype, page = parts[1], int(parts[2])
            masks = sorted(ignored_masks if mtype == "ignored" else whitelist_masks)
            PER   = 8
            total = max(1, (len(masks) + PER - 1) // PER)
            send_message(cid,
                fmt_masks(mtype),
                markup=kb_masks_page(mtype, page, total, masks), edit_id=mid)

    # ─── удаление из списка ───
    elif cd.startswith("rm_"):
        parts = cd.split("_", 2)
        if len(parts) == 3:
            ltype, name = parts[1], parts[2]
            if ltype == "ignored":
                ignored_procs.discard(name)
                _save(IGNORED_FILE, list(ignored_procs))
                send_message(cid, f"🔔 <code>{escape(name)}</code> удалён из игнорируемых",
                             markup=kb_lists(), edit_id=mid)
            else:
                whitelist_procs.discard(name)
                _save(WHITELIST_FILE, list(whitelist_procs))
                send_message(cid, f"❌ <code>{escape(name)}</code> удалён из белого списка",
                             markup=kb_lists(), edit_id=mid)

    # ─── удаление маски ───
    elif cd.startswith("rmmask_"):
        parts = cd.split("_", 2)
        if len(parts) == 3:
            mtype, mask = parts[1], parts[2]
            if mtype == "ignored":
                ignored_masks.discard(mask)
                _save(IGNORED_MASKS_FILE, list(ignored_masks))
                send_message(cid, f"🔔 Маска <code>{escape(mask)}</code> удалена из игнорируемых",
                             markup=kb_masks(), edit_id=mid)
            else:
                whitelist_masks.discard(mask)
                _save(WHITELIST_MASKS_FILE, list(whitelist_masks))
                send_message(cid, f"❌ Маска <code>{escape(mask)}</code> удалена из белого списка",
                             markup=kb_masks(), edit_id=mid)

    # ─── очистка списка ───
    elif cd.startswith("clear_"):
        ltype = cd.split("_", 1)[1]
        if ltype == "ignored":
            ignored_procs.clear()
            ignored_procs.update(DEFAULT_SYSTEM)
            _save(IGNORED_FILE, list(ignored_procs))
            send_message(cid, "✅ Игнорируемые очищены (восстановлены системные)",
                         markup=kb_lists(), edit_id=mid)
        elif ltype == "whitelist":
            whitelist_procs.clear()
            _save(WHITELIST_FILE, list(whitelist_procs))
            send_message(cid, "✅ Белый список очищен", markup=kb_lists(), edit_id=mid)

    # ─── очистка масок ───
    elif cd.startswith("clearmasks_"):
        mtype = cd.split("_", 1)[1]
        if mtype == "ignored":
            ignored_masks.clear()
            _save(IGNORED_MASKS_FILE, [])
            send_message(cid, "✅ Маски игнора очищены", markup=kb_masks(), edit_id=mid)
        elif mtype == "whitelist":
            whitelist_masks.clear()
            _save(WHITELIST_MASKS_FILE, [])
            send_message(cid, "✅ Маски белого списка очищены", markup=kb_masks(), edit_id=mid)

    # ─── добавить в игнорируемые ───
    elif cd.startswith("add_ignored_"):
        name = cd[len("add_ignored_"):]
        ignored_procs.add(name)
        _save(IGNORED_FILE, list(ignored_procs))
        send_message(cid, f"🚫 <code>{escape(name)}</code> добавлен в игнорируемые", edit_id=mid)

    # ─── добавить в белый список ───
    elif cd.startswith("add_whitelist_"):
        name = cd[len("add_whitelist_"):]
        whitelist_procs.add(name)
        _save(WHITELIST_FILE, list(whitelist_procs))
        send_message(cid, f"⭐ <code>{escape(name)}</code> добавлен в белый список", edit_id=mid)

    # ─── маска игнора ───
    elif cd.startswith("add_imask_"):
        mask = cd[len("add_imask_"):]
        ignored_masks.add(mask)
        _save(IGNORED_MASKS_FILE, list(ignored_masks))
        send_message(cid,
            f"🔇 Маска <code>{escape(mask)}</code> добавлена в игнорируемые\n"
            f"💡 Поймает все процессы, содержащие «{mask}» в имени",
            edit_id=mid)

    # ─── маска вайтлиста ───
    elif cd.startswith("add_wmask_"):
        mask = cd[len("add_wmask_"):]
        whitelist_masks.add(mask)
        _save(WHITELIST_MASKS_FILE, list(whitelist_masks))
        send_message(cid,
            f"✅ Маска <code>{escape(mask)}</code> добавлена в белый список\n"
            f"💡 Поймает все процессы, содержащие «{mask}» в имени",
            edit_id=mid)

    # ─── статистика процесса ───
    elif cd.startswith("pstat_"):
        name = cd[len("pstat_"):]
        send_message(cid, fmt_proc_stats(name), edit_id=mid)

    elif cd == "stats_total":
        send_message(cid, fmt_stats_total(), markup=kb_stats_menu(), edit_id=mid)

    elif cd == "stats_clear":
        process_stats.clear()
        _save(STATS_FILE, {})
        send_message(cid, "✅ Статистика очищена", markup=kb_stats_menu(), edit_id=mid)

    # ─── разделы помощи ───
    elif cd == "help_cmds":
        send_message(cid,
            "<b>📖 Основные команды</b>\n\n"
            "/start — активировать бот\n"
            "/stop — отключить уведомления\n"
            "/menu — главное меню\n/about — версия и ссылки на GitHub\n"
            "/scenario — фильтр Netdata\n"
            "/check — проверить файлы служб экрана входа\n"
            "/status — RAM, CPU, диск, порты\n"
            "/settings — настройки фильтров\n"
            "/list — игнорируемые процессы\n"
            "/whitelist — белый список\n"
            "/imask [маска] — маски игнора\n"
            "/wmask [маска] — маски белого списка\n"
            "/history &lt;имя&gt; — история процесса\n"
            "/quiet 22:00-08:00 — тихие часы\n"
            "/setcpu 5 — CPU порог (%)\n"
            "/setram 100 — RAM порог (MB)",
            markup=kb_help(), edit_id=mid)

    elif cd == "help_filters":
        send_message(cid,
            "<b>⚙️ Режимы работы</b>\n\n"
            "🚫 <b>Чёрный список</b> — уведомлять обо всём кроме игнорируемых\n"
            "⭐ <b>Белый список</b> — только явно разрешённые процессы\n"
            "🧠 <b>Умный</b> — белый список имеет приоритет, остальные фильтруются чёрным\n\n"
            "<b>Пороги CPU/RAM</b> — игнорировать процессы ниже порога\n"
            "<b>Тихие часы</b> — нет уведомлений в указанное время",
            markup=kb_help(), edit_id=mid)

    elif cd == "help_stats":
        send_message(cid,
            "<b>📊 Статистика и мониторинг</b>\n\n"
            "• /status — CPU, RAM, диск, открытые порты\n"
            "• /history &lt;имя&gt; — история запусков процесса\n"
            "• Меню Статистика — топ процессов\n\n"
            "История хранится до 2000 событий на процесс.",
            markup=kb_help(), edit_id=mid)

    elif cd == "help_lists":
        send_message(cid,
            "<b>🔧 Управление списками и масками</b>\n\n"
            "При уведомлении о процессе нажми:\n"
            "• 🚫 Игнорировать точно — добавить имя в чёрный список\n"
            "• ⭐ В белый список точно — добавить имя в белый список\n"
            "• 🔇 Маска — игнорировать все процессы с похожим именем\n"
            "• ✅ Маска — разрешить все процессы с похожим именем\n\n"
            "Маски поддерживают regex:\n"
            "<code>runc</code> → поймает <code>runc:[2:INIT]</code>\n"
            "<code>kworker/\\d+</code> → только с номером\n\n"
            "Просмотр и удаление: /imask и /wmask без аргументов.",
            markup=kb_help(), edit_id=mid)

    else:
        log.warning("Unknown callback: %s", cd)
        send_message(cid, "⚠️ Неизвестное действие.", markup=kb_main(), edit_id=mid)

# ─────────────────────────────────────────────
#  ПОТОКИ
# ─────────────────────────────────────────────
def bot_listener() -> None:
    global last_update_id
    log.info("🤖 Bot listener started")
    while not stop_event.is_set():
        try:
            updates = get_updates(last_update_id + 1, timeout=25)
            for upd in updates:
                last_update_id = upd["update_id"]
                if "callback_query" in upd:
                    handle_callback(upd["callback_query"])
                elif "message" in upd and "text" in upd["message"]:
                    handle_command(upd["message"])
        except Exception as e:
            log.error("Bot listener error: %s", e)
            time.sleep(3)
        else:
            time.sleep(0.3)

def notification_flusher() -> None:
    log.info("📤 Notification flusher started")
    while not stop_event.is_set():
        time.sleep(5)
        try:
            with _lock:
                for cid in list(pending.keys()):
                    procs = [p for p in pending[cid] if should_notify(p, cid)]
                    if not procs:
                        pending[cid].clear()
                        continue
                    if is_quiet(cid):
                        continue
                    s = get_settings(cid)
                    if s["group_notifications"]:
                        try:
                            first_time = datetime.strptime(procs[0]["create_time"], "%Y-%m-%d %H:%M:%S")
                            if (datetime.now() - first_time).seconds < s["group_interval"]:
                                continue
                        except Exception:
                            pass
                    send_batch(cid, procs)
                    pending[cid].clear()
        except Exception as e:
            log.error("Flusher error: %s", e)

def ssh_journal(since):
    from systemd import journal
    reader = journal.Reader()
    try:
        reader.this_boot()
        reader.add_match(_SYSTEMD_UNIT="ssh.service", _COMM="sshd")
        reader.seek_realtime(datetime.fromtimestamp(since))
        events = defaultdict(list)
        for row in reader:
            message = row.get("MESSAGE", "")
            if not isinstance(message, str) or not row.get("_PID"):
                continue
            if row.get("_EXE") not in (None, "/usr/sbin/sshd"):
                continue
            events[int(row["_PID"])].append((row["__REALTIME_TIMESTAMP"].timestamp(), message))
        return events
    finally:
        reader.close()


SSH_SUCCESS = ("Accepted ", "pam_unix(sshd:session): session opened")


def ssh_outcome(info, events):
    # Дочерний процесс разделения привилегий пишет в журнал через родителя.
    pids = [info["pid"]]
    if info["username"] == "sshd" and info.get("ssh_parent"):
        pids.append(info["ssh_parent"])
    messages = [msg for pid in pids for ts, msg in events.get(pid, ())
                if ts >= info["ssh_start"] - 0.1]
    if any(m.startswith(SSH_SUCCESS) for m in messages):
        return "accepted"
    if any(m.endswith(" [preauth]") and m.startswith((
            "Disconnected from ", "Received disconnect from ", "Connection closed by ",
            "Connection reset by ", "Disconnecting ", "Timeout before authentication"))
            for m in messages):
        return "preauth"
    return "unknown"


def resolve_ssh(waiting, now, seen=None):
    if not waiting:
        return []
    try:
        events = ssh_journal(max(now - 120, min(p["ssh_start"] for p in waiting) - 1))
    except (ImportError, OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        log.warning("Журнал SSH недоступен: %s", type(exc).__name__)
        events = None
    if seen is None:
        seen = {}
    for key in list(seen):
        if seen[key] < now - 120:
            del seen[key]
    ready, keep = [], []
    for info in waiting:
        result = ssh_outcome(info, events or {})
        if result != "accepted":
            if result == "unknown" and now - info["ssh_seen"] < 45:
                keep.append(info)
            continue
        # Два процесса могут ссылаться на одну запись об успешном входе.
        pids = [info["pid"]]
        if info["username"] == "sshd" and info.get("ssh_parent"):
            pids.append(info["ssh_parent"])
        keys = {(pid, ts) for pid in pids for ts, msg in events.get(pid, ())
                if ts >= info["ssh_start"] - 0.1 and msg.startswith(SSH_SUCCESS)}
        duplicate = any(key in seen for key in keys)
        seen.update(dict.fromkeys(keys, now))
        if duplicate:
            continue
        for pid in pids:
            for ts, msg in events.get(pid, ()):
                if ts < info["ssh_start"] - 0.1:
                    continue
                match = re.match(r"Accepted ([\w@./-]+) for ([^ ]+) from ([^ ]+) port [0-9]+", msg)
                if match:
                    info["ssh_accept"] = msg
                    method, user, addr = match.groups()
                    try:
                        addr = ipaddress.ip_address(addr)
                    except ValueError:
                        continue
                    method = {"publickey": "ключ", "password": "пароль"}.get(method, method)
                    info["ssh_detail"] = f"{user[:100]} · {addr} · {method[:50]}"
                    break
            if "ssh_detail" in info:
                break
        info["ssh_result"] = result
        ready.append(info)
    waiting[:] = keep
    return ready


def matches_ssh_job(message, job):
    match = re.fullmatch(
        r"Accepted publickey for (\S+) from (\S+) port \d+ ssh2: \S+ (SHA256:[A-Za-z0-9+/]{43})",
        message)
    return bool(match and isinstance(job, dict)
                and match.groups() == (job.get("user"), job.get("address"), job.get("fingerprint"))
                and job["user"] not in ("root", "sshd"))


def filter_ssh_job(items, job, now, last):
    if not isinstance(job, dict) or not job.get("user"):
        return items, last
    ready = []
    for item in items:
        if (item.get("name") != "sshd" or item.get("exe") != "/usr/sbin/sshd"
                or not item.get("verification", "").endswith(VERIFIED_FILE)):
            ready.append(item)
            continue
        if matches_ssh_job(item.get("ssh_accept", ""), job):
            if last is not None and 0 <= now - last < 86400:
                continue
            last = now
        elif item.get("username") == job["user"] and item.get("ssh_parent"):
            # psutil derives start time from boot time. It can lag journal wall time.
            start = item["ssh_start"]
            tolerance = 5
            try:
                events = ssh_journal(start - tolerance)
                if any(abs(ts - start) <= tolerance and matches_ssh_job(msg, job)
                       for ts, msg in events.get(item["ssh_parent"], ())):
                    continue
            except (ImportError, OSError, ValueError, RuntimeError, KeyError, TypeError):
                pass
        ready.append(item)
    return ready, last


def process_monitor() -> None:
    global known_pids
    log.info("🔍 Process monitor started, known pids: %d", len(known_pids))
    save_counter = 0
    waiting = []
    seen_ssh = {}
    job = _load(Path(BASE_DIR) / "ssh_job.json", {})
    last_job = None
    while not stop_event.is_set():
        try:
            current   = set()
            new_procs: List[psutil.Process] = []
            for proc in psutil.process_iter():
                current.add(proc.pid)
                if proc.pid not in known_pids:
                    new_procs.append(proc)
            known_pids = current

            ready = []
            filter_ssh = _load(ssh_noise_file(), True) is True
            for proc in new_procs:
                info = get_proc_info(proc)
                if not info:
                    continue
                if (filter_ssh and info["name"] == "sshd" and info["exe"] == "/usr/sbin/sshd"
                        and isinstance(job, dict) and info["username"] == job.get("user")):
                    info["verification"] = verify_executable(info["pid"], info["exe"])
                if (filter_ssh and info["name"] == "sshd" and info["exe"] == "/usr/sbin/sshd"
                        and info["username"] in ("root", "sshd")):
                    info["ssh_seen"] = time.time()
                    info["verification"] = verify_executable(info["pid"], info["exe"])
                    if info["verification"].endswith(VERIFIED_FILE):
                        waiting.append(info)
                        continue
                ready.append(info)
            ready.extend(resolve_ssh(waiting, time.time(), seen_ssh))
            if filter_ssh:
                ready, last_job = filter_ssh_job(ready, job, time.monotonic(), last_job)
            for info in ready:
                for cid in list(active_users):
                    if not should_notify(info, cid):
                        continue
                    s = get_settings(cid)
                    if "verification" not in info:
                        info["verification"] = verify_executable(info["pid"], info["exe"])
                    if s["track_stats"]:
                        record_stat(info)
                    if s["group_notifications"]:
                        with _lock:
                            pending[cid].append(info)
                    else:
                        if not is_quiet(cid):
                            send_message(cid, fmt_process(info),
                                         markup=kb_process(info["name"], scenario=info.get("scenario")))

            save_counter += 1
            if save_counter >= 60:
                save_counter = 0
                _save(STATS_FILE, dict(process_stats))

        except Exception as e:
            log.error("Monitor error: %s", e)

        time.sleep(CHECK_INTERVAL)

# ─────────────────────────────────────────────
#  ТОЧКА ВХОДА
# ─────────────────────────────────────────────
F2B_FILE = Path("/etc/fail2ban/jail.d/process-monitor.local")
F2B_MARKER = Path(BASE_DIR) / "fail2ban-installed.json"


def setup_fail2ban():
    # Только первичная установка на чистой Debian. Существующее ПО не перенастраиваем.
    if os.environ.get("MONITOR_AUTO_FAIL2BAN", "1") != "1" or F2B_MARKER.exists():
        return
    if sys.platform != "linux" or os.geteuid() != 0:
        return
    import platform
    try:
        release = platform.freedesktop_os_release()
        if (release.get("ID"), release.get("VERSION_ID")) != ("debian", "12"):
            return
        if (Path("/usr/bin/fail2ban-client").exists() or Path("/etc/fail2ban").exists()
                or Path("/usr/local/bin/fail2ban-client").exists()):
            log.info("Fail2ban уже установлен или настроен. Конфигурация сохранена.")
            return
        if not Path("/usr/sbin/sshd").exists() or not Path("/run/systemd/system").is_dir():
            return

        def run(*args):
            return subprocess.run(args, check=True, timeout=600, text=True, stdout=subprocess.PIPE,
                                  umask=0o022, env=dict(os.environ, DEBIAN_FRONTEND="noninteractive",
                                                       NEEDRESTART_MODE="l")).stdout

        ports = re.findall(r"^port ([0-9]+)$", run("/usr/sbin/sshd", "-T"), re.M)
        if not ports:
            raise ValueError("Порт SSH не определён")
        run("/usr/bin/apt-get", "update")
        config = ("[sshd]\nenabled = true\nbackend = systemd\nbanaction = nftables-multiport\n"
                  f"port = {','.join(ports)}\nfindtime = 10m\nmaxretry = 5\nbantime = 1h\n")
        F2B_FILE.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        with F2B_FILE.open("x", encoding="utf-8") as file:
            file.write(config)
        run("/usr/bin/apt-get", "-y", "--no-remove", "--no-install-recommends", "install",
            "fail2ban", "python3-systemd", "nftables")
        run("/usr/bin/fail2ban-client", "-t")
        run("/usr/bin/systemctl", "enable", "--now", "fail2ban")
        run("/usr/bin/fail2ban-client", "status", "sshd")
        _save(str(F2B_MARKER), True)
        log.info("Fail2ban установлен, защита SSH активна")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        log.error("Не удалось настроить Fail2ban. Проверьте службу и журнал: %s", exc)


def main() -> None:
    log.info("=" * 55)
    log.info("🚀  Process Monitor Pro  v%s", VERSION)
    log.info("=" * 55)

    load_all()
    log.info("Пользователей: %d  Игнорируемых: %d  Белый список: %d  Масок: %d+%d",
             len(active_users), len(ignored_procs), len(whitelist_procs),
             len(ignored_masks), len(whitelist_masks))

    global known_pids
    known_pids = {p.pid for p in psutil.process_iter()}
    log.info("Процессов при старте: %d", len(known_pids))

    threads = [
        Thread(target=setup_fail2ban, name="Fail2banSetup", daemon=True),
        Thread(target=register_menu, name="TelegramMenu", daemon=True),
        Thread(target=update_checker,      name="UpdateChecker",  daemon=True),
        Thread(target=bot_listener,        name="BotListener",    daemon=True),
        Thread(target=notification_flusher, name="Flusher",        daemon=True),
        Thread(target=process_monitor,     name="ProcessMonitor",  daemon=False),
    ]
    for t in threads:
        t.start()
        log.info("Thread started: %s", t.name)

    try:
        threads[-1].join()
    except KeyboardInterrupt:
        log.info("Остановка по Ctrl+C...")
        stop_event.set()
    finally:
        save_all()
        log.info("✅ Данные сохранены. Выход.")


if __name__ == "__main__":
    main()
