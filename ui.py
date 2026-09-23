"""Terminal HUD for boxscan. Color + stages + percent bar. No extra deps."""
from __future__ import annotations

import os
import re
import shutil
import sys
import time
from datetime import datetime

NMAP_PCT_RE = re.compile(r"About\s+([0-9.]+)%\s+done", re.I)
NMAP_OPEN_RE = re.compile(r"Discovered open port\s+(\d+)/(tcp|udp)", re.I)
NMAP_ETC_RE = re.compile(r"ETC:\s*([0-9:]+)")
INTERESTING_RE = re.compile(
    r"(?i)(open port|Interesting ports|Service detection|Nmap scan report|"
    r"Status:\s*(200|204|301|302|307|401|403)|"
    r"\b(OS details|Computer name|Domain name|namingContext)\b|"
    r"Disk\s+|Sharename|Anonymous FTP|login allowed)"
)


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


class Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def dim(self, t: str) -> str:
        return self.wrap("2", t)

    def bold(self, t: str) -> str:
        return self.wrap("1", t)

    def green(self, t: str) -> str:
        return self.wrap("32", t)

    def bright_green(self, t: str) -> str:
        return self.wrap("1;32", t)

    def cyan(self, t: str) -> str:
        return self.wrap("36", t)

    def bright_cyan(self, t: str) -> str:
        return self.wrap("1;36", t)

    def magenta(self, t: str) -> str:
        return self.wrap("35", t)

    def yellow(self, t: str) -> str:
        return self.wrap("33", t)

    def red(self, t: str) -> str:
        return self.wrap("31", t)

    def bright_red(self, t: str) -> str:
        return self.wrap("1;31", t)

    def white(self, t: str) -> str:
        return self.wrap("97", t)

    def black_on_green(self, t: str) -> str:
        return self.wrap("30;42", t)

    def black_on_cyan(self, t: str) -> str:
        return self.wrap("30;46", t)


class HUD:
    """Scrollable logs + a pinned progress bar on the last line."""

    def __init__(self, color: bool | None = None) -> None:
        self.color = _supports_color() if color is None else color
        self.c = Palette(self.color)
        self.tty = sys.stdout.isatty()
        self.started = time.time()
        self.stage = "boot"
        self.stage_idx = 0
        self.stage_total = 6
        self.detail = "warming up"
        self.percent = 0.0
        self._stage_base = 0.0
        self._stage_span = 0.0
        self._bar_up = False
        self._width = shutil.get_terminal_size((88, 24)).columns
        self.open_ports: list[str] = []

    def elapsed(self) -> str:
        secs = int(time.time() - self.started)
        return f"{secs // 60:02d}:{secs % 60:02d}"

    def _term_width(self) -> int:
        try:
            return max(60, shutil.get_terminal_size((88, 24)).columns)
        except OSError:
            return 88

    def _erase_bar(self) -> None:
        if self._bar_up and self.tty:
            sys.stdout.write("\r\033[2K")
            sys.stdout.flush()
            self._bar_up = False

    def _bar_line(self) -> str:
        width = self._term_width()
        pct = max(0.0, min(100.0, self.percent))
        label = f"{pct:5.1f}%"
        inner = 28
        filled = int(round(inner * pct / 100.0))
        filled = min(inner, max(0, filled))
        if filled <= 0:
            body = "░" * inner
        elif filled >= inner:
            body = "█" * inner
        else:
            body = "█" * filled + "░" * (inner - filled)
        bar = self.c.bright_green(body) if pct < 100 else self.c.black_on_green(body)
        stage = f"{self.stage_idx}/{self.stage_total} {self.stage}"
        detail = self.detail.replace("\n", " ").strip()
        left = f" {self.c.cyan('▸')} {self.c.bold(label)} [{bar}] {self.c.yellow(stage)}"
        clock = self.c.dim(self.elapsed())
        raw_len = 1 + 7 + 3 + inner + 2 + len(stage) + 3 + len(clock)
        room = max(8, width - raw_len - 4)
        if len(detail) > room:
            detail = detail[: max(0, room - 1)] + "…"
        return f"{left}  {self.c.dim(detail)}  {clock}"

    def _draw_bar(self) -> None:
        if not self.tty:
            return
        line = self._bar_line()
        sys.stdout.write("\r\033[2K" + line)
        sys.stdout.flush()
        self._bar_up = True

    def say(self, msg: str) -> None:
        self._erase_bar()
        print(msg, flush=True)
        self._draw_bar()

    def set_progress(self, percent: float, detail: str | None = None) -> None:
        self.percent = max(0.0, min(100.0, percent))
        if detail is not None:
            self.detail = detail
        self._draw_bar()

    def begin_stage(self, idx: int, total: int, name: str, base: float, span: float, detail: str) -> None:
        self.stage_idx = idx
        self.stage_total = total
        self.stage = name
        self._stage_base = base
        self._stage_span = span
        self.percent = base
        self.detail = detail
        self._erase_bar()
        rule = "═" * max(20, min(56, self._term_width() - 8))
        title = f" STAGE {idx}/{total}  {name.upper()} "
        pad = max(0, len(rule) - len(title))
        left, right = pad // 2, pad - pad // 2
        banner = f"╔{rule}╗"
        mid = f"║{' ' * left}{title}{' ' * right}║"
        foot = f"╚{rule}╝"
        print()
        print(self.c.bright_cyan(banner), flush=True)
        print(self.c.bright_cyan("║") + self.c.bold(self.c.white(mid[1:-1])) + self.c.bright_cyan("║"), flush=True)
        print(self.c.bright_cyan(foot), flush=True)
        print(self.c.dim(f"    {detail}"), flush=True)
        self._draw_bar()

    def stage_progress(self, fraction: float, detail: str | None = None) -> None:
        frac = max(0.0, min(1.0, fraction))
        self.set_progress(self._stage_base + self._stage_span * frac, detail)

    def banner(self, target: str, box_dir: str, dry_run: bool = False) -> None:
        user = os.environ.get("USER") or os.environ.get("LOGNAME") or "operator"
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        mode = "DRY-RUN" if dry_run else "LIVE ENUM"
        art = r"""
    ██████╗  ██████╗ ██╗  ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
    ██╔══██╗██╔═══██╗╚██╗██╔╝██╔════╝██╔════╝██╔══██╗████╗  ██╗
    ██████╔╝██║   ██║ ╚███╔╝ ███████╗██║     ███████║██╔██╗ ██╗
    ██╔══██╗██║   ██║ ██╔██╗ ╚════██║██║     ██╔══██║██║╚██╗██║
    ██████╔╝╚██████╔╝██╔╝ ██╗███████║╚██████╗██║  ██║██║ ╚████║
    ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
"""
        self._erase_bar()
        for line in art.splitlines():
            if line.strip():
                print(self.c.bright_green(line))
        print(self.c.magenta("              ▓▒░  enumeration-only recon  ░▒▓"))
        print()
        rows = [
            ("operator", user),
            ("target  ", target),
            ("box dir ", box_dir),
            ("mode    ", mode),
            ("stamp   ", now),
        ]
        width = max(len(v) for _, v in rows)
        print(self.c.cyan("  ┌" + "─" * (14 + width) + "┐"))
        for k, v in rows:
            print(self.c.cyan("  │ ") + self.c.dim(k) + self.c.cyan(" │ ") + self.c.bold(self.c.white(v.ljust(width))) + self.c.cyan(" │"))
        print(self.c.cyan("  └" + "─" * (14 + width) + "┘"))
        print(self.c.dim("  authorized labs / exam targets only — no exploits, no sprays"))
        print(flush=True)

    def boot_sequence(self) -> None:
        frames = [
            ("boot.sys", "loading recon stack"),
            ("net.link", "binding outbound sockets"),
            ("tpl.db ", "indexing port templates"),
            ("hud.init", "arming stage tracker"),
        ]
        for tag, msg in frames:
            self.say(self.c.dim("  [") + self.c.green("*") + self.c.dim("] ") + self.c.cyan(tag) + self.c.dim("  // ") + msg)
            time.sleep(0.08)

    def info(self, msg: str) -> None:
        self.say(self.c.green("[+]") + " " + msg)

    def warn(self, msg: str) -> None:
        self.say(self.c.yellow("[-]") + " " + msg)

    def error(self, msg: str) -> None:
        self.say(self.c.bright_red("[!]") + " " + msg)

    def cmd(self, cmd: str, dry: bool = False) -> None:
        tag = self.c.magenta("[DRY]") if dry else self.c.bright_cyan("[RUN]")
        self.say(f"{tag} {self.c.white(cmd)}")
        self.detail = cmd if len(cmd) < 80 else cmd[:77] + "…"
        self._draw_bar()

    def ok(self, title: str, seconds: float, extra: str = "") -> None:
        tail = f"  {self.c.dim(extra)}" if extra else ""
        self.say(self.c.bright_green("[ok]") + f" {seconds:.1f}s  {title}{tail}")

    def fail(self, title: str, code: int, seconds: float) -> None:
        self.say(self.c.red("[fail]") + f" exit {code} after {seconds:.1f}s  {title}")

    def skip(self, title: str, reason: str) -> None:
        self.say(self.c.yellow("[skip]") + f" {title}  {self.c.dim(reason)}")

    def hit(self, msg: str) -> None:
        self.say(self.c.black_on_green(" OPEN ") + " " + self.c.bright_green(msg))
        self.open_ports.append(msg)

    def look(self, msg: str) -> None:
        self.say(self.c.magenta("[?]") + " " + self.c.yellow("look at") + self.c.dim(" → ") + msg)

    def done(self, notes: str) -> None:
        self.percent = 100.0
        self.stage = "complete"
        self.detail = "recon finished"
        self._erase_bar()
        print()
        print(self.c.bright_green("  ╔═════════════════════════════════════════════╗"))
        print(self.c.bright_green("  ║  SCAN COMPLETE  ·  notes written           ║"))
        print(self.c.bright_green("  ╚═════════════════════════════════════════════╝"))
        seen: set[str] = set()
        unique = []
        for p in self.open_ports:
            if p not in seen:
                seen.add(p)
                unique.append(p)
        if unique:
            print(self.c.bold("  open during this run:"))
            for p in unique:
                print("    " + self.c.green("▸") + " " + p)
        print(self.c.dim(f"  elapsed {self.elapsed()}"))
        print(self.c.cyan("  notes ") + notes)
        print(self.c.dim("  enum only — foothold stays in Exploit.md"))
        print(flush=True)

    def on_scan_line(self, line: str, nmap_hook=None) -> None:
        raw = line.rstrip("\n")
        if not raw.strip():
            return
        m = NMAP_PCT_RE.search(raw)
        if m:
            pct = float(m.group(1))
            etc = NMAP_ETC_RE.search(raw)
            detail = f"nmap {pct:.1f}% done"
            if etc:
                detail += f"  ETC {etc.group(1)}"
            if nmap_hook:
                nmap_hook(pct / 100.0, detail)
            else:
                self.detail = detail
                self._draw_bar()
            return
        m = NMAP_OPEN_RE.search(raw)
        if m:
            self.hit(f"{m.group(1)}/{m.group(2)}")
            return
        if INTERESTING_RE.search(raw):
            clipped = raw.strip()
            if len(clipped) > 140:
                clipped = clipped[:137] + "…"
            self.say(self.c.dim("    │ ") + clipped)


hud = HUD()


def configure(plain: bool) -> HUD:
    global hud
    hud = HUD(color=False if plain else None)
    return hud
