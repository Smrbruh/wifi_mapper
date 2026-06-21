#!/usr/bin/env python3
"""
Wi-Fi Channel Mapper v1.0  (Жезказган, 2026)
=============================================

Пассивный анализатор загруженности Wi-Fi каналов 2.4 ГГц.
Сканирует эфир через airodump-ng, парсит результаты, считает
"коэффициент загруженности" по каналам и рекомендует лучший канал
для нового роутера.

ВНИМАНИЕ: скрипт работает только пассивно — он слушает уже
существующий радиотрафик (beacon-фреймы точек доступа) и не
передаёт, не деавторизует и не атакует ничьи устройства.

Требования:
    - Kali Linux (или любой Linux с aircrack-ng suite)
    - Беспроводной адаптер, переведённый в режим monitor
      (airmon-ng start <interface>)
    - root / sudo

Использование:
    sudo python3 wifi_channel_mapper.py <monitor_interface> [--export] [--time 60]

Пример:
    sudo python3 wifi_channel_mapper.py wlan0mon --export
"""

import argparse
import csv
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime

# ----------------------------------------------------------------------------
# ANSI цвета
# ----------------------------------------------------------------------------

class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"


def supports_color() -> bool:
    return sys.stdout.isatty()


# Если вывод не в терминал (например, перенаправлен в файл), отключаем цвета
if not supports_color():
    for attr in list(vars(C).keys()):
        if not attr.startswith("__"):
            setattr(C, attr, "")


# ----------------------------------------------------------------------------
# Банер и мелкие утилиты UI
# ----------------------------------------------------------------------------

BANNER = rf"""{C.CYAN}{C.BOLD}
 __      __.__  _____.__       _________ .__                            .__
/  \    /  \__|/ ____\__|      \_   ___ \|  |__ _____    ____   ____   ____ |  |
\   \/\/   /  \   __\|  |      /    \  \/|  |  \\__  \  /    \ /    \_/ __ \|  |
 \        /|  ||  |  |  |      \     \___|   Y  \/ __ \|   |  \   |  \  ___/|  |__
  \__/\  / |__||__|  |__|       \______  /___|  (____  /___|  /___|  /\___  >____/
       \/                              \/     \/     \/     \/     \/     \/
              {C.RESET}{C.MAGENTA}{C.BOLD}M A P P E R  v1.0{C.RESET}{C.DIM}   (Жезказган, 2026){C.RESET}
"""

OUI_DB = {
    # Небольшая встроенная база производителей по первым 3 байтам MAC (OUI).
    # Не претендует на полноту — покрывает самых частых "домашних" вендоров.
    "00:1A:11": "Google",
    "00:1D:7E": "Cisco-Linksys",
    "00:23:69": "Cisco",
    "00:0C:42": "Routerboard/MikroTik",
    "00:26:CE": "Cisco-Linksys",
    "00:1F:33": "Netgear",
    "00:14:6C": "Netgear",
    "20:E5:2A": "Netgear",
    "C0:3F:0E": "Netgear",
    "00:26:F2": "D-Link",
    "00:1B:11": "D-Link",
    "00:24:01": "D-Link",
    "AC:F1:DF": "D-Link",
    "14:CC:20": "TP-Link",
    "50:C7:BF": "TP-Link",
    "A4:2B:B0": "TP-Link",
    "C4:6E:1F": "TP-Link",
    "EC:08:6B": "TP-Link",
    "F4:F2:6D": "TP-Link",
    "98:DE:D0": "TP-Link",
    "B0:48:7A": "Zyxel",
    "00:13:49": "Zyxel",
    "1C:74:0D": "Zyxel",
    "28:6C:07": "Zyxel",
    "50:64:2B": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "8C:53:C3": "Xiaomi",
    "34:CE:00": "Xiaomi",
    "64:09:80": "Xiaomi",
    "F8:A2:D6": "Xiaomi",
    "AC:84:C6": "ASUS",
    "04:92:26": "ASUS",
    "1C:B7:2C": "ASUS",
    "2C:56:DC": "ASUS",
    "38:2C:4A": "ASUS",
    "70:8B:CD": "Huawei",
    "00:E0:FC": "Huawei",
    "10:47:80": "Huawei",
    "48:46:FB": "Huawei",
    "00:1E:10": "Huawei",
    "FC:42:03": "MikroTik",
    "B8:69:F4": "MikroTik",
    "64:D1:54": "MikroTik",
    "18:FD:74": "Apple (AirPort)",
    "90:72:40": "Apple (AirPort)",
    "A4:B1:97": "Apple (AirPort)",
}


def lookup_vendor(mac: str) -> str:
    if not mac or mac.count(":") != 5:
        return "Неизвестно"
    oui = mac.upper()[:8]
    return OUI_DB.get(oui, "Неизвестно")


def progress_bar(remaining: int, total: int):
    """Печатает обновляемую строку прогресса сканирования."""
    elapsed = total - remaining
    width = 30
    filled = int(width * elapsed / total) if total else width
    bar = "█" * filled + "░" * (width - filled)
    sys.stdout.write(
        f"\r{C.YELLOW}⏳ Сканирование эфира: [{bar}] "
        f"{elapsed:>3}s / {total}s осталось {remaining:>3}s{C.RESET}   "
    )
    sys.stdout.flush()


def histogram_bar(percent: float, width: int = 20) -> str:
    """ASCII-гистограмма загруженности канала."""
    percent = max(0, min(100, percent))
    filled = int(width * percent / 100)
    bar = "█" * filled + "░" * (width - filled)
    if percent >= 70:
        color = C.RED
    elif percent >= 40:
        color = C.YELLOW
    else:
        color = C.GREEN
    return f"{color}[{bar}] {percent:5.1f}%{C.RESET}"


def die(msg: str, code: int = 1):
    print(f"\n{C.RED}{C.BOLD}❌ Ошибка:{C.RESET} {msg}")
    sys.exit(code)


# ----------------------------------------------------------------------------
# Проверки окружения
# ----------------------------------------------------------------------------

def check_root():
    if os.geteuid() != 0:
        die(
            "Скрипт должен быть запущен с правами root (sudo).\n"
            f"   Используй: {C.CYAN}sudo python3 {os.path.basename(__file__)} <interface>{C.RESET}"
        )


def check_tool(name: str):
    if shutil.which(name) is None:
        die(
            f"Не найдена утилита '{name}'. Установи aircrack-ng suite:\n"
            f"   {C.CYAN}sudo apt install aircrack-ng{C.RESET}"
        )


def check_interface(iface: str):
    """Проверяет, что интерфейс существует и похож на monitor-mode интерфейс."""
    result = subprocess.run(
        ["iw", "dev"], capture_output=True, text=True
    )
    if iface not in result.stdout:
        die(
            f"Интерфейс '{iface}' не найден.\n"
            f"   Проверь список интерфейсов: {C.CYAN}iw dev{C.RESET}\n"
            f"   Если адаптер не в режиме monitor, включи его так:\n"
            f"   {C.CYAN}sudo airmon-ng start <твой_интерфейс>{C.RESET}"
        )

    mode_check = subprocess.run(
        ["iw", "dev", iface, "info"], capture_output=True, text=True
    )
    if "type monitor" not in mode_check.stdout:
        die(
            f"Интерфейс '{iface}' не в режиме monitor.\n"
            f"   Переведи его в monitor mode:\n"
            f"   {C.CYAN}sudo airmon-ng start {iface}{C.RESET}\n"
            f"   (обычно получившийся интерфейс будет называться {iface}mon)"
        )


# ----------------------------------------------------------------------------
# Сканирование через airodump-ng
# ----------------------------------------------------------------------------

def run_scan(iface: str, duration: int, out_prefix: str):
    """
    Запускает airodump-ng в фоне на 2.4 ГГц диапазоне (каналы 1-13),
    пишет CSV, ждёт duration секунд, затем останавливает процесс.
    """
    cmd = [
        "airodump-ng",
        "--band", "bg",          # только 2.4 ГГц, каналы 1-14
        "--output-format", "csv",
        "--write", out_prefix,
        iface,
    ]

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=os.setsid,
        )
    except FileNotFoundError:
        die("Не удалось запустить airodump-ng. Убедись, что aircrack-ng установлен.")

    print(f"{C.CYAN}📡 Запущено сканирование на интерфейсе {C.BOLD}{iface}{C.RESET}{C.CYAN} "
          f"(диапазон 2.4 ГГц, каналы 1-13){C.RESET}\n")

    try:
        for remaining in range(duration, 0, -1):
            progress_bar(remaining, duration)
            time.sleep(1)
    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}⚠ Сканирование прервано пользователем, "
              f"обрабатываю собранные данные...{C.RESET}")
    finally:
        sys.stdout.write("\n")
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)
        # дать airodump-ng время дописать файл
        time.sleep(1)


def find_csv(out_prefix: str) -> str:
    """airodump-ng добавляет суффикс -01.csv и т.п."""
    directory = os.path.dirname(out_prefix) or "."
    base = os.path.basename(out_prefix)
    candidates = [
        f for f in os.listdir(directory)
        if f.startswith(base) and f.endswith(".csv")
    ]
    if not candidates:
        return ""
    candidates.sort()
    return os.path.join(directory, candidates[-1])


# ----------------------------------------------------------------------------
# Парсинг CSV airodump-ng
# ----------------------------------------------------------------------------

def parse_airodump_csv(path: str):
    """
    airodump-ng CSV состоит из двух секций: точки доступа (AP) и клиенты,
    разделённые пустой строкой. Нас интересует только секция AP.
    Колонки (типично): BSSID, First time seen, Last time seen, channel,
    Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV,
    LAN IP, ID-length, ESSID, Key
    """
    if not os.path.exists(path):
        return []

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    sections = content.split("\r\n\r\n")
    if len(sections) < 1:
        return []

    ap_section = sections[0].strip().splitlines()
    if len(ap_section) < 2:
        return []

    reader = csv.reader(ap_section)
    header = next(reader, None)
    if not header:
        return []

    header = [h.strip() for h in header]

    def col_idx(name_options):
        for i, h in enumerate(header):
            if h in name_options:
                return i
        return -1

    idx_bssid = col_idx(["BSSID"])
    idx_channel = col_idx(["channel", "Channel"])
    idx_power = col_idx(["Power", "power"])
    idx_essid = col_idx(["ESSID"])

    networks = []
    for row in reader:
        if not row or len(row) < max(idx_bssid, idx_channel, idx_power, idx_essid) + 1:
            continue
        try:
            channel_raw = row[idx_channel].strip()
            channel = int(channel_raw)
        except (ValueError, IndexError):
            continue

        if not (1 <= channel <= 13):
            continue

        try:
            power = int(row[idx_power].strip())
        except (ValueError, IndexError):
            power = -100  # неизвестный сигнал считаем слабым

        bssid = row[idx_bssid].strip() if idx_bssid >= 0 else ""
        essid = row[idx_essid].strip() if idx_essid >= 0 else "<hidden>"
        if not essid:
            essid = "<hidden>"

        networks.append({
            "bssid": bssid,
            "channel": channel,
            "power": power,
            "essid": essid,
            "vendor": lookup_vendor(bssid),
        })

    return networks


# ----------------------------------------------------------------------------
# Анализ загруженности
# ----------------------------------------------------------------------------

def analyze_channels(networks):
    """
    Возвращает dict channel -> {count, avg_power, load_score, load_pct}
    Загруженность = Количество_сетей * 10 + (100 - Средний_сигнал) / 2
    Средний_сигнал здесь берём как "приведённый к положительной шкале":
    PWR от airodump-ng обычно отрицательный (например, -65 dBm).
    Переводим в условную шкалу 0-100, где 100 = очень сильный сигнал (-30 dBm и выше),
    0 = очень слабый (-100 dBm и ниже). Это нужно, чтобы формула из задания
    (100 - Средний_сигнал) имела физический смысл.
    """
    by_channel = {ch: [] for ch in range(1, 14)}
    for net in networks:
        by_channel[net["channel"]].append(net)

    results = {}
    for ch, nets in by_channel.items():
        count = len(nets)
        if count == 0:
            results[ch] = {
                "count": 0,
                "avg_power_dbm": None,
                "avg_signal_pct": 100,  # нет сетей = эфир чист
                "load_score": 0.0,
                "load_pct": 0.0,
            }
            continue

        avg_dbm = sum(n["power"] for n in nets) / count
        # переводим dBm (-100..-30) в шкалу силы сигнала 0..100
        avg_signal_pct = max(0, min(100, int((avg_dbm + 100) * (100 / 70))))

        load_score = count * 10 + (100 - avg_signal_pct) / 2
        results[ch] = {
            "count": count,
            "avg_power_dbm": round(avg_dbm, 1),
            "avg_signal_pct": avg_signal_pct,
            "load_score": round(load_score, 2),
            "networks": nets,
        }

    # нормализуем load_score в проценты загруженности (0-100%) относительно
    # теоретического максимума (когда на канале много сильных сетей)
    max_possible = max((r["load_score"] for r in results.values()), default=1) or 1
    # Если все каналы пустые, чтобы не делить на 0 -> ставим верхнюю границу разумной
    ceiling = max(max_possible, 50)

    for ch, r in results.items():
        r["load_pct"] = round(min(100.0, (r["load_score"] / ceiling) * 100), 1)

    return results


def best_channel(results):
    non_empty = {ch: r for ch, r in results.items() if r["count"] > 0}
    pool = non_empty if non_empty else results
    best_ch = min(pool, key=lambda ch: pool[ch]["load_score"])
    cleanliness = round(100 - pool[best_ch]["load_pct"], 1)
    return best_ch, cleanliness


# ----------------------------------------------------------------------------
# Вывод таблицы
# ----------------------------------------------------------------------------

def print_report(results, best_ch, cleanliness):
    print()
    print(f"{C.CYAN}{C.BOLD}📊  Wi-Fi Channel Mapper v1.0  (Жезказган, 2026){C.RESET}")
    print("=" * 78)
    print(f" {'Канал':<6} {'Сетей':<7} {'Сигнал(dBm)':<13} {'Загруженность':<16} Рекомендация")
    print("-" * 78)

    for ch in range(1, 14):
        r = results[ch]
        if r["count"] == 0:
            print(f" {ch:<6} {0:<7} {'—':<13} "
                  f"{histogram_bar(0):<16} {C.GREEN}✅ Свободен{C.RESET}")
            continue

        pwr = f"{r['avg_power_dbm']:.0f}"
        recommend = (
            f"{C.GREEN}✅ Рекомендую{C.RESET}"
            if ch == best_ch
            else (f"{C.RED}❌ Перегружен{C.RESET}" if r["load_pct"] >= 50
                  else f"{C.YELLOW}⚠ Средне{C.RESET}")
        )
        print(f" {ch:<6} {r['count']:<7} {pwr:<13} "
              f"{histogram_bar(r['load_pct']):<16} {recommend}")

    print("=" * 78)
    print(f"{C.GREEN}{C.BOLD}✅ Лучший канал: {best_ch} (чистота: {cleanliness:.0f}%){C.RESET}\n")


def print_vendor_table(networks):
    if not networks:
        return
    print(f"{C.MAGENTA}{C.BOLD}📡 Обнаруженные точки доступа:{C.RESET}")
    print("-" * 78)
    print(f" {'BSSID':<19} {'Канал':<7} {'Сигнал':<8} {'Производитель':<18} ESSID")
    print("-" * 78)
    for n in sorted(networks, key=lambda x: x["channel"]):
        print(f" {n['bssid']:<19} {n['channel']:<7} {n['power']:<8} "
              f"{n['vendor']:<18} {n['essid']}")
    print("-" * 78 + "\n")


# ----------------------------------------------------------------------------
# Сохранение истории и экспорт отчёта
# ----------------------------------------------------------------------------

def save_history(results, history_path="wifi_channel_history.csv"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    file_exists = os.path.exists(history_path)
    with open(history_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(["timestamp", "channel", "networks_count",
                              "avg_power_dbm", "load_score", "load_pct"])
        for ch in range(1, 14):
            r = results[ch]
            writer.writerow([
                timestamp, ch, r["count"],
                r["avg_power_dbm"] if r["avg_power_dbm"] is not None else "",
                r["load_score"], r["load_pct"],
            ])
    print(f"{C.DIM}💾 История сохранена в {history_path}{C.RESET}")


def export_report(results, best_ch, cleanliness, networks, iface, duration):
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"wifi_report_{timestamp}.txt"

    lines = []
    lines.append("=" * 70)
    lines.append("   WI-FI CHANNEL MAPPER — ОТЧЁТ О СКАНИРОВАНИИ")
    lines.append(f"   Жезказган, {datetime.now().strftime('%d.%m.%Y %H:%M:%S')}")
    lines.append("=" * 70)
    lines.append(f"Интерфейс:         {iface}")
    lines.append(f"Длительность скана: {duration} сек")
    lines.append(f"Найдено сетей:      {len(networks)}")
    lines.append("")
    lines.append(f"{'Канал':<8}{'Сетей':<8}{'Сигнал(dBm)':<14}{'Загруженность %':<18}{'Статус'}")
    lines.append("-" * 70)
    for ch in range(1, 14):
        r = results[ch]
        pwr = f"{r['avg_power_dbm']:.0f}" if r["avg_power_dbm"] is not None else "—"
        status = "РЕКОМЕНДУЕТСЯ" if ch == best_ch else (
            "ПЕРЕГРУЖЕН" if r["load_pct"] >= 50 else "СВОБОДЕН/СРЕДНЕ"
        )
        lines.append(f"{ch:<8}{r['count']:<8}{pwr:<14}{r['load_pct']:<18}{status}")
    lines.append("-" * 70)
    lines.append(f"\nЛУЧШИЙ КАНАЛ: {best_ch} (чистота: {cleanliness:.0f}%)\n")

    if networks:
        lines.append("Обнаруженные точки доступа:")
        lines.append("-" * 70)
        for n in sorted(networks, key=lambda x: x["channel"]):
            lines.append(
                f"  {n['bssid']}  ch{n['channel']:<3}  {n['power']:>4} dBm  "
                f"{n['vendor']:<16}  {n['essid']}"
            )
    lines.append("=" * 70)

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"{C.GREEN}📄 Отчёт экспортирован в файл: {filename}{C.RESET}")
    return filename


def cleanup_temp_files(out_prefix: str):
    directory = os.path.dirname(out_prefix) or "."
    base = os.path.basename(out_prefix)
    removed = 0
    for f in os.listdir(directory):
        if f.startswith(base) and (
            f.endswith(".csv") or f.endswith(".cap") or
            f.endswith(".kismet.csv") or f.endswith(".kismet.netxml") or
            f.endswith(".log.csv")
        ):
            try:
                os.remove(os.path.join(directory, f))
                removed += 1
            except OSError:
                pass
    if removed:
        print(f"{C.DIM}🧹 Удалено временных файлов: {removed}{C.RESET}")


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Пассивный анализатор загруженности Wi-Fi каналов (2.4 ГГц)."
    )
    parser.add_argument("interface", help="Имя интерфейса в режиме monitor (например, wlan0mon)")
    parser.add_argument("--time", type=int, default=60, help="Длительность сканирования в секундах (по умолчанию 60)")
    parser.add_argument("--export", action="store_true", help="Сохранить полный текстовый отчёт")
    args = parser.parse_args()

    print(BANNER)

    check_root()
    check_tool("airodump-ng")
    check_tool("iw")
    check_interface(args.interface)

    out_prefix = os.path.join("/tmp", f"wifi_scan_{os.getpid()}")

    run_scan(args.interface, args.time, out_prefix)

    csv_path = find_csv(out_prefix)
    if not csv_path:
        cleanup_temp_files(out_prefix)
        die(
            "Сканирование не дало результатов: CSV-файл не создан.\n"
            "   Проверь, что интерфейс действительно в monitor mode и адаптер "
            "поддерживает мониторинг 2.4 ГГц."
        )

    networks = parse_airodump_csv(csv_path)

    if not networks:
        cleanup_temp_files(out_prefix)
        die(
            "За время сканирования не обнаружено ни одной сети.\n"
            "   Попробуй увеличить время сканирования (--time 120) или сменить "
            "место/антенну."
        )

    results = analyze_channels(networks)
    b_ch, cleanliness = best_channel(results)

    print_vendor_table(networks)
    print_report(results, b_ch, cleanliness)
    save_history(results)

    if args.export:
        export_report(results, b_ch, cleanliness, networks, args.interface, args.time)

    cleanup_temp_files(out_prefix)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}⚠ Прервано пользователем.{C.RESET}")
        sys.exit(130)
