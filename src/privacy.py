"""Read local capture activity and visible Flatpak permissions."""
import configparser
import json
import subprocess
from pathlib import Path

PIPEWIRE_CLASSES = {
    "Stream/Input/Audio": ("Microphone", "Audio/Source"),
    "Stream/Input/Video": ("Camera", "Video/Source"),
}

def command(argv):
    try:
        return subprocess.run(argv, capture_output=True, text=True,
                              errors="replace", timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        return None

def pipewire_capture(objects):
    nodes = {item["id"]: item.get("info", {}) for item in objects
             if item.get("type") == "PipeWire:Interface:Node"}
    active = {"Microphone": set(), "Camera": set()}
    for item in objects:
        if item.get("type") != "PipeWire:Interface:Link":
            continue
        link = item.get("info", {})
        if link.get("state") != "active":
            continue
        stream = nodes.get(link.get("input-node-id"), {})
        props = stream.get("props", {})
        kind = PIPEWIRE_CLASSES.get(props.get("media.class"))
        if kind is None or stream.get("state") != "running":
            continue
        category, source_class = kind
        source = nodes.get(link.get("output-node-id"), {}).get("props", {})
        if source.get("media.class") != source_class or source.get("node.name", "").endswith(".monitor"):
            continue
        app = (props.get("application.process.binary") or props.get("application.name")
               or props.get("application.id") or "App name unavailable")
        active[category].add(app)
    return active

def camera_handles():
    devices = sorted(str(path) for path in Path("/dev").glob("video[0-9]*"))
    if not devices:
        return set()
    result = command(["/usr/bin/fuser", *devices])
    if result is None or result.returncode not in (0, 1):
        return None
    apps = set()
    for pid in result.stdout.split():
        if not pid.isdecimal():
            continue
        try:
            apps.add(Path("/proc", pid, "comm").read_text(errors="replace").strip())
        except OSError:
            apps.add("App name unavailable")
    return apps

def activity():
    result = command(["/usr/bin/pw-dump"])
    capture = {"Microphone": None, "Camera": None}
    if result and result.returncode == 0:
        try:
            capture = pipewire_capture(json.loads(result.stdout))
        except (TypeError, KeyError, AttributeError, ValueError):
            pass
    return capture, camera_handles()

def permission_flags(metadata, camera_allowed):
    config = configparser.ConfigParser(interpolation=None, strict=False)
    config.read_string(metadata)
    sockets = config.get("Context", "sockets", fallback="").split(";")
    devices = config.get("Context", "devices", fallback="").split(";")
    permissions = []
    if "pulseaudio" in sockets or "all" in devices:
        permissions.append("Audio input may be available")
    if "all" in devices:
        permissions.append("Broad device access may include cameras")
    if camera_allowed:
        permissions.append("Camera permission saved")
    return permissions

def flatpak_permissions():
    installed = command(["/usr/bin/flatpak", "list", "--app", "--columns=application,name,installation"])
    if installed is None or installed.returncode:
        return None, True
    portal = command(["/usr/bin/flatpak", "permissions", "devices"])
    allowed = set()
    if portal and portal.returncode == 0:
        for row in portal.stdout.splitlines():
            fields = row.split()
            if len(fields) >= 4 and fields[:2] == ["devices", "camera"] and fields[3] == "yes":
                allowed.add(fields[2])
    entries = []
    incomplete = portal is None or portal.returncode != 0
    for row in installed.stdout.splitlines():
        fields = row.split("\t")
        if len(fields) != 3:
            continue
        app_id, name, installation = fields
        scope = "--" + installation if installation in ("user", "system") else "--installation=" + installation
        details = command(["/usr/bin/flatpak", "info", scope, "--show-permissions", "--", app_id])
        if details is None or details.returncode != 0:
            incomplete = True
            continue
        try:
            flags = permission_flags(details.stdout, app_id in allowed)
        except configparser.Error:
            incomplete = True
            continue
        if flags:
            entries.append((name or app_id, app_id, installation, flags))
    return sorted(entries), incomplete
