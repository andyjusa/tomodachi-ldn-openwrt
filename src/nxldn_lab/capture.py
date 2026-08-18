from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

from .frames import parse_action_frame


def payloads_from_pcap(path: Path) -> list[tuple[int, str, bytes]]:
    """Return valid legacy LDN ActionFrame payloads from a capture."""
    tshark = shutil.which("tshark")
    if tshark is None:
        raise RuntimeError("tshark is required to read PCAP files")
    command = [
        tshark,
        "-r",
        str(path),
        "-Y",
        "wlan.fixed.category_code == 127 && data.data",
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "wlan.sa",
        "-e",
        "data.data",
    ]
    completed = subprocess.run(command, check=True, capture_output=True, text=True)
    found: list[tuple[int, str, bytes]] = []
    for line in completed.stdout.splitlines():
        columns = line.split("\t")
        if len(columns) != 3:
            continue
        try:
            payload = bytes.fromhex(columns[2])
            parse_action_frame(payload)
        except ValueError:
            continue
        found.append((int(columns[0]), columns[1], payload))
    return found
