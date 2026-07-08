#!/usr/bin/env python3
"""Stormshield SNS monitor: CBN interface throughput and top hosts (MONITOR/HOSTS)."""

from __future__ import annotations

import argparse
import configparser
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any

try:
    import curses
except ImportError:
    if sys.platform == "win32":
        sys.stderr.write(
            "curses required. On Windows: pip install windows-curses\n"
        )
    raise

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_HOST = "10.5.1.1"
DEFAULT_INTERFACE = "cbn"
DEFAULT_POLL_SECONDS = 2.0
DEFAULT_HOST_MAX = 15
CONFIG_FILENAME = "stormshield_monitor.ini"


@dataclass
class HostRow:
    addr: str
    name: str
    interface: str
    down_mbps: float
    up_mbps: float
    bytes_in: int = 0
    bytes_out: int = 0


@dataclass
class MonitorState:
    lock: threading.Lock = field(default_factory=threading.Lock)
    running: bool = True
    last_error: str | None = None
    host_warning: str | None = None
    last_poll_ts: float | None = None
    appliance_name: str = ""
    firmware: str = ""
    log_access: str = "unknown"
    iface_name: str = DEFAULT_INTERFACE
    cbn_down_mbps: float | None = None
    cbn_up_mbps: float | None = None
    hosts: list[HostRow] = field(default_factory=list)
    privacy_acquired: bool = False


def load_ini_config(path: str) -> dict[str, str]:
    if not os.path.isfile(path):
        return {}
    parser = configparser.ConfigParser()
    parser.read(path, encoding="utf-8")
    if not parser.has_section("stormshield"):
        return {}
    return {k: v for k, v in parser.items("stormshield") if v.strip()}


def resolve_settings(args: argparse.Namespace) -> dict[str, Any]:
    ini = load_ini_config(os.path.join(SCRIPT_DIR, CONFIG_FILENAME))

    def pick(name: str, arg_val: Any, ini_key: str | None = None, env_key: str | None = None):
        if arg_val is not None:
            return arg_val
        key = ini_key or name
        if key in ini and ini[key].strip():
            return ini[key].strip()
        if env_key and os.environ.get(env_key, "").strip():
            return os.environ.get(env_key, "").strip()
        return None

    host = pick("host", args.host, env_key="SNS_HOST") or DEFAULT_HOST
    user = pick("user", args.user, env_key="SNS_USER")
    password = pick("password", args.password, env_key="SNS_PASSWORD")
    if not user or not password:
        raise SystemExit(
            f"Missing credentials. Set --user/--password, {CONFIG_FILENAME}, "
            "or SNS_USER / SNS_PASSWORD."
        )

    iface = pick("interface", args.interface, env_key="SNS_INTERFACE") or DEFAULT_INTERFACE
    privacy = pick("privacy_code", args.privacy_code, "privacy_code", "SNS_PRIVACY_CODE")
    host_max = pick("host_max", args.host_max, env_key="SNS_HOST_MAX")
    poll = pick("poll_interval", args.poll_interval, env_key="SNS_POLL_INTERVAL")

    ssl_verify = args.ssl_verify
    if ssl_verify is None:
        raw = pick("ssl_verify", None, "ssl_verify", "SNS_SSL_VERIFY")
        if raw is not None:
            ssl_verify = str(raw).lower() in ("1", "true", "yes", "on")
        else:
            ssl_verify = False

    return {
        "host": host,
        "user": user,
        "password": password,
        "interface": iface.lower(),
        "privacy_code": privacy,
        "host_max": int(host_max) if host_max else DEFAULT_HOST_MAX,
        "poll_interval": float(poll) if poll else DEFAULT_POLL_SECONDS,
        "ssl_verify": bool(ssl_verify),
        "release_on_exit": not args.no_release_on_exit,
    }


def bits_per_sec_to_mbps(bits_per_sec: float) -> float:
    return bits_per_sec / 1_000_000.0


def parse_throughput_field(raw: str | None) -> float:
    """Parse throughput=mac,current,max,... (values in bits per second)."""
    if not raw:
        return 0.0
    parts = str(raw).split(",")
    if len(parts) < 2:
        return 0.0
    try:
        return bits_per_sec_to_mbps(float(parts[1]))
    except ValueError:
        return 0.0


def find_interface_row(data: dict[str, Any], iface: str) -> dict[str, Any] | None:
    rows = data.get("Result") or data.get("result") or []
    if isinstance(rows, dict):
        rows = [rows]
    iface_l = iface.lower()
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name", "")).lower()
        # name=user,real — e.g. cbn,ethernet1
        if name == iface_l or name.startswith(iface_l + ","):
            return row
        if "," in name and name.split(",", 1)[0] == iface_l:
            return row
        if name.startswith(iface_l):
            return row
    return None


def interface_throughput(row: dict[str, Any]) -> tuple[float, float]:
    down_raw = row.get("throughput") or row.get("throughput_in")
    up_raw = row.get("throughput_out")
    return parse_throughput_field(down_raw), parse_throughput_field(up_raw)


def command_error_text(resp: Any, label: str) -> str:
    if resp is None:
        return f"{label} failed (no response)"
    detail = (getattr(resp, "output", None) or getattr(resp, "msg", None) or "").strip()
    detail = " ".join(detail.split())
    ret = getattr(resp, "ret", None)
    if detail:
        return f"{label} failed (ret={ret}): {detail[:220]}"
    return f"{label} failed (ret={ret})"


def command_succeeded(resp: Any) -> bool:
    if resp is None:
        return False
    ret = getattr(resp, "ret", None)
    return isinstance(ret, int) and 100 <= ret < 200


def reconnect_client(client: Any) -> None:
    try:
        client.disconnect()
    except Exception:
        pass
    client.connect()


def fetch_monitor_hosts(
    client: Any,
    host_max: int,
    *,
    privacy_active: bool,
) -> tuple[list[HostRow], str | None]:
    """Try several MONITOR HOST forms; return hosts and optional warning."""
    commands = (
        f"MONITOR HOST maxcount={host_max}",
        f"MONITOR HOST bandwidth=1 maxcount={host_max}",
        "MONITOR HOST",
    )
    last_err = "MONITOR HOST failed"
    for cmd in commands:
        try:
            resp = client.send_command(cmd)
        except Exception as exc:
            last_err = f"MONITOR HOST failed: {exc}"
            continue
        if command_succeeded(resp):
            hosts = parse_monitor_hosts(resp.data)[:host_max]
            return hosts, None
        last_err = command_error_text(resp, "MONITOR HOST")
    if not privacy_active:
        last_err += " — press O or set privacy_code in stormshield_monitor.ini"
    return [], last_err


def parse_monitor_hosts(data: dict[str, Any]) -> list[HostRow]:
    rows = data.get("Result") or data.get("result") or []
    if isinstance(rows, dict):
        rows = [rows]
    hosts: list[HostRow] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        addr = str(row.get("addr", ""))
        if not addr:
            continue
        try:
            bytes_in = int(row.get("byte", 0) or 0)
        except (TypeError, ValueError):
            bytes_in = 0
        try:
            bytes_out = int(row.get("byte_count", 0) or 0)
        except (TypeError, ValueError):
            bytes_out = 0
        hosts.append(
            HostRow(
                addr=addr,
                name=str(row.get("name", addr)),
                interface=str(row.get("interface", "")),
                down_mbps=parse_throughput_field(row.get("throughput")),
                up_mbps=parse_throughput_field(row.get("throughput_out")),
                bytes_in=bytes_in,
                bytes_out=bytes_out,
            )
        )
    hosts.sort(key=lambda h: h.down_mbps + h.up_mbps, reverse=True)
    return hosts


def session_has_privacy_access(sessionlevel: str) -> bool:
    return "privacy_access" in (sessionlevel or "").lower()


def describe_log_access(sessionlevel: str, acquired: bool) -> str:
    if session_has_privacy_access(sessionlevel) or acquired:
        return "full (private data)"
    if "privacy_read" in (sessionlevel or "").lower():
        return "supervisor (privacy_read)"
    return "limited (anonymized)"


def acquire_privacy_ticket(client: Any, code: str) -> None:
    code = code.strip().replace(" ", "").replace("-", "")
    if len(code) != 16 or not code.isdigit():
        raise ValueError("Privacy ticket must be a 16-digit code from your supervisor.")
    cmd = f"SYSTEM RIGHT TICKET ACQUIRE passphrase={code}"
    resp = client.send_command(cmd)
    if not command_succeeded(resp):
        raise RuntimeError(command_error_text(resp, "Ticket acquire"))
    reconnect_client(client)


def release_privacy_ticket(client: Any) -> None:
    resp = client.send_command("SYSTEM RIGHT TICKET RELEASE")
    if not command_succeeded(resp):
        raise RuntimeError(command_error_text(resp, "Ticket release"))
    reconnect_client(client)


def poll_appliance(client: Any, settings: dict[str, Any], state: MonitorState) -> None:
    iface = settings["interface"]
    host_max = settings["host_max"]

    iface_resp = client.send_command(f"MONITOR INTERFACE name={iface}")
    if not command_succeeded(iface_resp):
        raise RuntimeError(command_error_text(iface_resp, "MONITOR INTERFACE"))

    row = find_interface_row(iface_resp.data, iface)
    if row is None:
        all_resp = client.send_command("MONITOR INTERFACE")
        if command_succeeded(all_resp):
            row = find_interface_row(all_resp.data, iface)
    if row is None:
        raise RuntimeError(f"Interface '{iface}' not found on appliance.")

    down_mbps, up_mbps = interface_throughput(row)
    with state.lock:
        privacy_active = session_has_privacy_access(
            getattr(client, "sessionlevel", "")
        ) or state.privacy_acquired
    hosts, host_warning = fetch_monitor_hosts(
        client, host_max, privacy_active=privacy_active
    )

    with state.lock:
        state.last_error = None
        state.host_warning = host_warning
        state.last_poll_ts = time.time()
        state.cbn_down_mbps = down_mbps
        state.cbn_up_mbps = up_mbps
        state.hosts = hosts
        state.log_access = describe_log_access(
            getattr(client, "sessionlevel", ""),
            state.privacy_acquired,
        )


def poll_worker(client: Any, settings: dict[str, Any], state: MonitorState) -> None:
    interval = settings["poll_interval"]
    while True:
        with state.lock:
            if not state.running:
                break
        try:
            poll_appliance(client, settings, state)
        except Exception as exc:
            with state.lock:
                state.last_error = str(exc)
        time.sleep(interval)


def safe_addnstr(stdscr, y: int, x: int, text: str, max_y: int, max_x: int) -> None:
    if y < 0 or y >= max_y or x >= max_x:
        return
    width = max_x - x - (1 if y >= max_y - 1 else 0)
    if width <= 0:
        return
    try:
        stdscr.addnstr(y, x, text, width)
    except curses.error:
        pass


def format_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    return f"{n / (1024 * 1024 * 1024):.2f} GB"


def draw_ui(stdscr, state: MonitorState, settings: dict[str, Any]) -> None:
    max_y, max_x = stdscr.getmaxyx()
    stdscr.clear()

    with state.lock:
        err = state.last_error
        host_warning = state.host_warning
        ts = state.last_poll_ts
        down = state.cbn_down_mbps
        up = state.cbn_up_mbps
        hosts = list(state.hosts)
        log_access = state.log_access
        appliance = state.appliance_name
        firmware = state.firmware

    y = 0
    title = f"Stormshield monitor — {settings['host']} ({appliance or 'SNS'})"
    safe_addnstr(stdscr, y, 0, title[: max_x - 1], max_y, max_x)
    y += 1
    if firmware:
        safe_addnstr(stdscr, y, 0, f"Firmware: {firmware}"[: max_x - 1], max_y, max_x)
        y += 1

    safe_addnstr(
        stdscr,
        y,
        0,
        f"Logs: {log_access}  |  Poll every {settings['poll_interval']:.0f}s  |  Q=quit  O=obtain ticket  L=release",
        max_y,
        max_x,
    )
    y += 2

    iface = settings["interface"]
    safe_addnstr(stdscr, y, 0, f"CBN interface ({iface}) — download / upload", max_y, max_x)
    y += 1
    if down is None or up is None:
        bw_line = "Throughput: waiting for first sample..."
    else:
        bw_line = f"Download (in):  {down:8.2f} Mbit/s    Upload (out): {up:8.2f} Mbit/s"
    safe_addnstr(stdscr, y, 0, bw_line, max_y, max_x)
    y += 1
    if ts:
        safe_addnstr(
            stdscr,
            y,
            0,
            f"Last update: {time.strftime('%H:%M:%S', time.localtime(ts))}",
            max_y,
            max_x,
        )
        y += 1
    if err:
        safe_addnstr(stdscr, y, 0, f"Error: {err}"[: max_x - 1], max_y, max_x)
        y += 1
    elif host_warning:
        safe_addnstr(stdscr, y, 0, f"Hosts: {host_warning}"[: max_x - 1], max_y, max_x)
        y += 1

    y += 1
    safe_addnstr(
        stdscr,
        y,
        0,
        "Top hosts (MONITOR / HOSTS) — download / upload Mbit/s",
        max_y,
        max_x,
    )
    y += 1
    header = f"{'IP / Name':<28} {'Iface':<8} {'Down':>8} {'Up':>8}  {'Bytes in':>10} {'Bytes out':>10}"
    safe_addnstr(stdscr, y, 0, header[: max_x - 1], max_y, max_x)
    y += 1
    safe_addnstr(stdscr, y, 0, "-" * min(max_x - 1, len(header)), max_y, max_x)
    y += 1

    for host in hosts:
        if y >= max_y - 1:
            break
        label = host.name if host.name != host.addr else host.addr
        if host.name != host.addr and len(label) < 24:
            label = f"{label} ({host.addr})"
        line = (
            f"{label:<28.28} {host.interface:<8.8} "
            f"{host.down_mbps:8.2f} {host.up_mbps:8.2f}  "
            f"{format_bytes(host.bytes_in):>10} {format_bytes(host.bytes_out):>10}"
        )
        safe_addnstr(stdscr, y, 0, line[: max_x - 1], max_y, max_x)
        y += 1

    if not hosts and y < max_y:
        safe_addnstr(
            stdscr,
            y,
            0,
            "(no hosts — press O or set privacy_code in stormshield_monitor.ini)",
            max_y,
            max_x,
        )

    stdscr.refresh()


def prompt_privacy_code(stdscr) -> str | None:
    max_y, max_x = stdscr.getmaxyx()
    prompt = "16-digit log ticket (empty to cancel): "
    curses.echo()
    curses.curs_set(1)
    try:
        safe_addnstr(stdscr, max_y - 2, 0, prompt, max_y, max_x)
        stdscr.clrtoeol()
        stdscr.refresh()
        raw = stdscr.getstr(max_y - 2, len(prompt), 32)
    finally:
        curses.noecho()
        curses.curs_set(0)
    if not raw:
        return None
    code = raw.decode("utf-8", errors="replace").strip()
    return code or None


def curses_main(stdscr, client: Any, settings: dict[str, Any], state: MonitorState) -> None:
    curses.curs_set(0)
    stdscr.nodelay(True)
    stdscr.timeout(200)

    worker = threading.Thread(
        target=poll_worker,
        args=(client, settings, state),
        daemon=True,
    )
    worker.start()

    while True:
        draw_ui(stdscr, state, settings)
        try:
            key = stdscr.getch()
        except curses.error:
            key = -1
        if key in (ord("q"), ord("Q")):
            with state.lock:
                state.running = False
            break
        if key in (ord("l"), ord("L")):
            try:
                release_privacy_ticket(client)
                with state.lock:
                    state.privacy_acquired = False
                    state.log_access = describe_log_access(client.sessionlevel, False)
                    state.host_warning = None
            except Exception as exc:
                with state.lock:
                    state.last_error = f"Release failed: {exc}"
        if key in (ord("o"), ord("O")):
            code = prompt_privacy_code(stdscr)
            if code:
                try:
                    acquire_privacy_ticket(client, code)
                    with state.lock:
                        state.privacy_acquired = True
                        state.log_access = describe_log_access(client.sessionlevel, True)
                        state.host_warning = None
                        state.last_error = None
                except Exception as exc:
                    with state.lock:
                        state.last_error = f"Obtain failed: {exc}"


def connect_client(settings: dict[str, Any]) -> Any:
    try:
        from stormshield.sns.sslclient import SSLClient
    except ImportError as exc:
        raise SystemExit(
            "stormshield.sns.sslclient is required. Run: pip install stormshield.sns.sslclient"
        ) from exc

    kwargs: dict[str, Any] = {
        "host": settings["host"],
        "port": 443,
        "user": settings["user"],
        "password": settings["password"],
        "sslverifyhost": False,
        "sslverifypeer": settings["ssl_verify"],
        "autoconnect": True,
    }
    client = SSLClient(**kwargs)
    # Prevent indefinite hangs on commands like MONITOR HOST when the
    # appliance returns a non-success code but keeps the connection open.
    client.session.timeout = 15
    return client


def load_appliance_info(client: Any, state: MonitorState) -> None:
    resp = client.send_command("SYSTEM PROPERTY")
    if not resp:
        return
    result = resp.data.get("Result") or resp.data.get("result") or {}
    if isinstance(result, dict):
        with state.lock:
            # SYSTEM PROPERTY does not expose a Hostname field on this firmware.
            # Use Model + SerialNumber as the appliance identifier.
            model = str(result.get("Model", "") or result.get("model", ""))
            serial = str(result.get("SerialNumber", "") or result.get("serialnumber", ""))
            state.appliance_name = f"{model} {serial}".strip() if (model or serial) else ""
            state.firmware = str(result.get("Version", "") or result.get("version", ""))


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Monitor Stormshield CBN throughput and top hosts via the SSL API. "
            f"Optional config: {CONFIG_FILENAME} or SNS_* environment variables."
        )
    )
    p.add_argument("--host", help=f"Appliance IP/hostname (default {DEFAULT_HOST})")
    p.add_argument("--user", help="Admin username")
    p.add_argument("--password", help="Admin password")
    p.add_argument(
        "--interface",
        help=f"Interface name for WAN/CBN (default {DEFAULT_INTERFACE})",
    )
    p.add_argument(
        "--privacy-code",
        help="16-digit supervisor ticket for full log/host monitoring (private data)",
    )
    p.add_argument("--host-max", type=int, help="Max hosts in MONITOR HOST table")
    p.add_argument("--poll-interval", type=float, help="Poll interval in seconds")
    p.add_argument(
        "--ssl-verify",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Verify appliance TLS certificate (default: off)",
    )
    p.add_argument(
        "--no-release-on-exit",
        action="store_true",
        help="Do not run SYSTEM RIGHT TICKET RELEASE on exit",
    )
    return p


def main() -> int:
    args = build_arg_parser().parse_args()
    try:
        settings = resolve_settings(args)
    except SystemExit:
        raise
    except Exception as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 1

    state = MonitorState(iface_name=settings["interface"])
    client = connect_client(settings)

    try:
        load_appliance_info(client, state)
        with state.lock:
            state.log_access = describe_log_access(client.sessionlevel, False)

        code = settings.get("privacy_code")
        if code:
            try:
                acquire_privacy_ticket(client, code)
                with state.lock:
                    state.privacy_acquired = True
                    state.log_access = describe_log_access(client.sessionlevel, True)
            except Exception as exc:
                print(f"Warning: could not acquire privacy ticket: {exc}", file=sys.stderr)
        elif not session_has_privacy_access(client.sessionlevel):
            print(
                "Note: host monitoring needs a log ticket. Press O in the TUI or set "
                "privacy_code in stormshield_monitor.ini.",
                file=sys.stderr,
            )

        curses.wrapper(lambda stdscr: curses_main(stdscr, client, settings, state))
    finally:
        if settings.get("release_on_exit") and state.privacy_acquired:
            try:
                release_privacy_ticket(client)
            except Exception:
                pass
        try:
            client.disconnect()
        except Exception:
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
