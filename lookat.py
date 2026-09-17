"""Attention hints from nmap + enum output. No CVEs, no exploit advice."""
from __future__ import annotations

import re
from pathlib import Path

COMMON_WEB_PORTS = {80, 443, 8080, 8443, 8000, 8888, 8008}
BORING_SHARES = {"IPC$", "PRINT$", "ipc$", "print$"}
LOOKAT_WEB_RE = re.compile(
    r"(?im)^(/[^\s]+)\s+\(Status:\s*(200|204|301|302|307|401|403)\)"
)
LOOKAT_HEADER_RE = re.compile(
    r"(?im)^(Server|X-Powered-By|Location|WWW-Authenticate|X-Generator):\s*(.+)$"
)
LOOKAT_SMTP_RE = re.compile(r"(?im)^(\S+)\s+exists\b")
LOOKAT_SNMP_RE = re.compile(
    r"(?i)(SNMPv2-MIB::sysName|iso\.3\.6\.1\.2\.1\.1\.5|HR-SW-RUN|hrSWRun|SNMPv2-MIB::sysDescr)"
)


def _slug(svc: dict) -> str:
    name = (svc.get("name") or "unknown").lower()
    if svc.get("tunnel") == "ssl" and name == "http":
        return "https"
    return name


def _url(ip: str, svc: dict) -> str:
    port = svc["port"]
    name = _slug(svc)
    tls = svc.get("tunnel") == "ssl" or name in {"https", "ssl/http"} or port in {443, 8443}
    scheme = "https" if tls else "http"
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{ip}"
    return f"{scheme}://{ip}:{port}"


def hints_from_services(services: list[dict], ip: str) -> list[str]:
    hints: list[str] = []
    seen: set[str] = set()

    def add(msg: str) -> None:
        if msg not in seen:
            seen.add(msg)
            hints.append(msg)

    tcp = {s["port"] for s in services if s["proto"] == "tcp"}
    names = {_slug(s) for s in services}
    if {88, 389, 445}.issubset(tcp) or ({88, 389}.issubset(tcp) and "microsoft-ds" in names):
        add("88/389/445 look like an AD box — grab hostname/domain for /etc/hosts")
    if 5985 in tcp or 5986 in tcp:
        add("WinRM is open (5985/5986) — check after you have creds, do not spray")
    hostnames = sorted({s.get("hostname") or "" for s in services if s.get("hostname")})
    for hn in hostnames:
        add(f"nmap hostname {hn} — consider /etc/hosts → {ip}")

    for s in services:
        port, proto = s["port"], s["proto"]
        name = _slug(s)
        product = " ".join(x for x in (s.get("product") or "", s.get("version") or "") if x).strip()
        label = f"{port}/{proto} {name}"
        if name in {"http", "https", "http-proxy", "http-alt"} and port not in COMMON_WEB_PORTS:
            add(f"{label}: uncommon web port — browse {_url(ip, s)}")
        if product:
            add(f"{label}: {product}")
        if name == "snmp":
            add(f"{label}: if the walk returns data, read sysName / running processes")
    return hints


def hints_from_output(svc: dict, title: str, output: str) -> list[str]:
    if not output or output.startswith("SKIPPED"):
        return []
    hints: list[str] = []
    label = f"{svc['port']}/{svc['proto']} {_slug(svc)}"
    title_l = (title or "").lower()

    for path, code in LOOKAT_WEB_RE.findall(output):
        if path.rstrip("/") in {"", "/index.html", "/index.php"} and code in {"403"}:
            continue
        hints.append(f"{label}: {path} → {code}")

    if "curl" in title_l:
        for header, value in LOOKAT_HEADER_RE.findall(output):
            hints.append(f"{label}: {header}: {value.strip()}")

    if any(tok in title_l for tok in ("smb", "smbclient", "netexec", "enum4linux")):
        for line in output.splitlines():
            if re.search(r"\bDisk\b", line):
                share = line.split()[0].strip().strip("\\/")
                if share and share not in BORING_SHARES:
                    hints.append(f"{label}: share {share}")
            if re.search(r"\b(READ|WRITE)\b", line) and not line.strip().startswith("#"):
                stripped = " ".join(line.split())
                if stripped and "IPC$" not in stripped.upper():
                    hints.append(f"{label}: {stripped}")

    if LOOKAT_SNMP_RE.search(output) and "Timeout: No Response" not in output:
        hints.append(f"{label}: snmpwalk returned MIB data")

    users = LOOKAT_SMTP_RE.findall(output)
    if users:
        shown = ", ".join(users[:8])
        extra = "" if len(users) <= 8 else f" (+{len(users) - 8} more)"
        hints.append(f"{label}: SMTP user(s) {shown}{extra}")

    if re.search(r"(?i)namingContext", output):
        hints.append(f"{label}: LDAP namingContexts present")

    return hints


def uniq_hints(items: list[str], limit: int = 40) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        item = item.strip()
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= limit:
            break
    return out


def write_look_at(path: Path, hints: list[str]) -> None:
    if not hints:
        block = "## Look at\n\nNothing jumped out of the enum output. Still read the notes.\n"
    else:
        lines = "\n".join(f"- {h}" for h in hints)
        block = (
            "## Look at\n\n"
            "Attention only — not a foothold plan. No CVEs, no exploit advice.\n\n"
            f"{lines}\n"
        )
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    existing = re.sub(r"\n## Look at\n.*", "", existing, flags=re.S)
    path.write_text(existing.rstrip() + "\n\n" + block, encoding="utf-8")
