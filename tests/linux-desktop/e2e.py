#!/usr/bin/env python3
"""TunnelDeck, end to end, on the real Plasma session of this machine.

Drives the app as a person would: real clicks through KWin's fake input
(td-input), the widgets through accessibility (AT-SPI), the windows and the
focus through KWin's scripting; checks what shows with screenshots and the
logs. The app runs with a configuration of its own (synthetic profiles, a
passwords file with a test master password) and in Brazilian Portuguese, the
words the scenarios look for.

What it does to the session, and puts back: a TunnelDeck already running is
stopped, and started again at the end; the tray clicks in preferences.ini;
accessibility turned on; the color scheme, dark for a moment. In the
session's keyring it only writes, and then deletes, the test profile's item.

    ./build.sh                   once: td-input, and KWin's leave for it
    ./run.sh [scenario ...]      all of them by default
"""
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import time
import traceback

import gi

gi.require_version("Atspi", "2.0")
gi.require_version("GdkPixbuf", "2.0")
gi.require_version("Secret", "1")
from gi.repository import Atspi, GdkPixbuf, Secret  # noqa: E402

HOME = pathlib.Path.home()
HERE = pathlib.Path(__file__).resolve().parent
# the build of this checkout, unless told otherwise
BUILD = pathlib.Path(os.environ.get("TUNNELDECK_BUILD", HERE.parents[1] / "build"))
APP = BUILD / "app/TunnelDeck"
RUN = HERE / "run"
SHOTS = RUN / "shots"
CONFIG = RUN / "config"
INPUT = str(HERE / "td-input")
PREFERENCES = HOME / ".local/share/TunnelDeck/preferences.ini"
MASTER = "e2e-master-pass"  # the test passwords file's
LAB_SECRET = "e2e-lab-secret"  # the test profile's, in the keyring
SERVICE = "io.github.iagodpassos.tunneldeck"
ESC, ENTER, CTRL, DIGIT = 1, 28, 29, {n: n + 1 for n in range(1, 10)}

PROFILES = {
    "version": 1,
    "settings": {"secrets": "file"},
    "profiles": [
        {"id": "head-office", "name": "Head Office", "primary": True, "stack": "forti",
         "credential": {"source": "local", "fields": {
             "host": "vpn.example.com", "username": "alice", "routes": "10.20.0.0/16",
             "dns_servers": "10.20.0.53", "dns_domain": "corp.example"}}},
        {"id": "branch", "name": "Branch & Co", "stack": "openvpn", "ovpn_file": "~/vpn/branch.ovpn",
         "credential": {"source": "local", "fields": {"username": "alice", "routes": "10.30.0.0/16"}}},
        {"id": "e2e-lab", "name": "Lab", "stack": "ipsec", "ike": "aes256-sha256-modp2048", "esp": "aes256-sha256",
         "credential": {"source": "local", "fields": {
             "host": "203.0.113.10", "username": "bob", "routes": "10.40.0.0/16", "subnet": "10.40.0.0/16"}}},
    ],
}


# ---- plumbing

class Fail(Exception):
    pass


def check(cond, what):
    if not cond:
        raise Fail(what)
    print(f"    ok: {what}", flush=True)


def note(text):
    print(f"    .. {text}", flush=True)


def sh(*args, timeout=30, env=None):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout, env=env)


def wait(pred, timeout=5.0, step=0.15):
    end = time.monotonic() + timeout
    while True:
        value = pred()
        if value or time.monotonic() > end:
            return value
        time.sleep(step)


def session_env():
    """plasmashell's environment: the session's, as an app started from the menu has it"""
    pid = sh("pgrep", "-x", "plasmashell").stdout.split()[0]
    env = {}
    for item in pathlib.Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"):
        if b"=" in item:
            key, value = item.decode(errors="replace").split("=", 1)
            env[key] = value
    return env


SESSION = session_env()
counter = 0


def shot(name):
    global counter
    counter += 1
    path = SHOTS / f"{counter:02d}-{name}.png"
    sh("spectacle", "-b", "-n", "-f", "-o", path, env=SESSION, timeout=20)
    wait(path.exists, 5)
    note(f"print {path.name}")
    return path


def pixel(path, x, y):
    pix = GdkPixbuf.Pixbuf.new_from_file(str(path))
    n = pix.get_n_channels()
    data = pix.get_pixels()
    i = y * pix.get_rowstride() + x * n
    return tuple(data[i:i + 3])


def click(x, y, button="left"):
    r = sh(INPUT, "click", int(x), int(y), button, env=SESSION)
    if r.returncode:
        raise Fail(f"td-input: {r.stderr.strip()}")
    time.sleep(0.25)


def key(*codes):
    sh(INPUT, "key", *codes, env=SESSION)
    time.sleep(0.25)


# ---- KWin

def kwin(body):
    """runs a KWin script; what it passes to OUT() comes back, as JSON"""
    tag = f"TDE2E{os.getpid()}x{int(time.time() * 1000)}"
    script = RUN / "kwin.js"
    script.write_text(body.replace("OUT(", f"console.info('{tag}', JSON.stringify(") .replace("/*END*/", "))"))
    since = time.time() - 1
    r = sh("busctl", "--user", "call", "org.kde.KWin", "/Scripting", "org.kde.kwin.Scripting",
           "loadScript", "ss", script, tag, env=SESSION)
    sid = r.stdout.split()[-1]
    sh("busctl", "--user", "call", "org.kde.KWin", f"/Scripting/Script{sid}", "org.kde.kwin.Script", "run", env=SESSION)
    out = []
    for _ in range(20):
        time.sleep(0.15)
        lines = sh("journalctl", "--user", "--since", f"@{since:.0f}", "--no-pager", "-o", "cat", env=SESSION).stdout
        out = [line.split(tag, 1)[1].strip() for line in lines.splitlines() if tag in line]
        if out:
            break
    sh("busctl", "--user", "call", "org.kde.KWin", "/Scripting", "org.kde.kwin.Scripting",
       "unloadScript", "s", tag, env=SESSION)
    return [json.loads(o) for o in out]


def windows():
    """TunnelDeck's windows, with where they are and which is active"""
    found = kwin("""
        const out = [];
        for (const w of workspace.windowList()) {
            // windows go by the desktop file; the quick panel, a layer of
            // the shell, by the program's name
            if (!["io.github.iagodpassos.tunneldeck", "TunnelDeck", "tunneldeck"].includes(w.resourceClass)) continue;
            const f = w.frameGeometry, c = w.clientGeometry;
            out.push({caption: w.caption, x: f.x, y: f.y, w: f.width, h: f.height, cx: c.x, cy: c.y,
                      active: w === workspace.activeWindow, taskbar: !w.skipTaskbar, normal: w.normalWindow,
                      minimized: w.minimized});
        }
        OUT(out/*END*/;
    """)
    return found[0] if found else []


def main_window():
    return next((w for w in windows() if w["taskbar"]), None)


def quick_panel():
    return next((w for w in windows() if not w["taskbar"] and w["w"] < 500), None)


def active():
    found = kwin("""
        const w = workspace.activeWindow;
        OUT(w ? {cls: w.resourceClass, caption: w.caption, taskbar: !w.skipTaskbar} : null/*END*/;
    """)
    return found[0] if found else None


def close_main_window():
    kwin("""
        for (const w of workspace.windowList())
            if (w.resourceClass == "io.github.iagodpassos.tunneldeck" && !w.skipTaskbar) w.closeWindow();
        OUT(1/*END*/;
    """)


# ---- accessibility

def apps():
    desktop = Atspi.get_desktop(0)
    return [desktop.get_child_at_index(i) for i in range(desktop.get_child_count())]


def application(name):
    return next((a for a in apps() if a is not None and a.get_name() == name), None)


def nodes(root, depth=0):
    if root is None or depth > 40:
        return
    yield root
    try:
        count = root.get_child_count()
    except Exception:
        return
    for i in range(count):
        try:
            child = root.get_child_at_index(i)
        except Exception:
            continue
        yield from nodes(child, depth + 1)


def showing(acc):
    try:
        return acc.get_state_set().contains(Atspi.StateType.SHOWING)
    except Exception:
        return False


def find(root, name=None, role=None, contains=None, visible=True):
    for acc in nodes(root):
        try:
            n, r = acc.get_name() or "", acc.get_role_name()
        except Exception:
            continue
        if name is not None and n != name:
            continue
        if contains is not None and contains not in n:
            continue
        if role is not None and r != role:
            continue
        if visible and not showing(acc):
            continue
        return acc
    return None


def texts(root):
    out = []
    for acc in nodes(root):
        if showing(acc) and acc.get_role_name() in ("label", "heading", "text", "push button", "button"):
            out.append(acc.get_name() or "")
    return out


def press(acc):
    if acc is None:
        raise Fail("nothing to press")
    Atspi.Action.do_action(acc, 0)
    time.sleep(0.4)


def press_named(name, role="button", root=None):
    """finds it anew each time: the app may have just put a new one in its place"""
    for _ in range(10):
        acc = find(root() if root else application("TunnelDeck"), name=name, role=role)
        if acc is not None:
            try:
                press(acc)
                return
            except gi.repository.GLib.GError:
                pass
        time.sleep(0.3)
    raise Fail(f"no {name!r} to press")


# the keys of a few characters, the same on a US and a Brazilian keyboard
KEYS = {**{c: k for c, k in zip("qwertyuiop", range(16, 26))}, **{c: k for c, k in zip("asdfghjkl", range(30, 39))},
        **{c: k for c, k in zip("zxcvbnm", range(44, 51))}, **{str(n): n + 1 for n in range(1, 10)}, "0": 11, "-": 12}


def type_keys(acc, text):
    """typed for real, key by key, where the widget has the keyboard"""
    Atspi.Component.grab_focus(acc)
    time.sleep(0.3)
    sh(INPUT, "keys", *[KEYS[c] for c in text], env=SESSION, timeout=60)
    time.sleep(0.3)


def type_into(acc, text):
    Atspi.EditableText.set_text_contents(acc, text)
    time.sleep(0.15)


def app_window(title=None):
    """the app's top-level accessible windows that show"""
    app = application("TunnelDeck")
    if app is None:
        return []
    out = []
    for i in range(app.get_child_count()):
        w = app.get_child_at_index(i)
        if w is not None and showing(w) and (title is None or w.get_name() == title):
            out.append(w)
    return out


def tray_icon():
    """where Plasma shows TunnelDeck's icon: its own accessibility tells"""
    shell = application("plasmashell")
    acc = find(shell, name="TunnelDeck", role="button")
    if acc is None:
        return None
    e = acc.get_extents(Atspi.CoordType.SCREEN)
    return (e.x + e.width // 2, e.y + e.height // 2, e)


def click_in_window(acc, win):
    """a real click on a widget of the main window"""
    e = acc.get_extents(Atspi.CoordType.WINDOW)
    click(win["cx"] + e.x + e.width / 2, win["cy"] + e.y + e.height / 2)


# ---- the app

def tunneldeck_pids():
    return [int(p) for p in sh("pgrep", "-x", "TunnelDeck").stdout.split()]


def stop_app():
    for pid in tunneldeck_pids():
        os.kill(pid, signal.SIGTERM)
    wait(lambda: not tunneldeck_pids(), 5)


def prepare_config(with_vault=False):
    """the session's settings (theme, fonts) with TunnelDeck's own beside them"""
    if CONFIG.exists():
        shutil.rmtree(CONFIG)
    CONFIG.mkdir(parents=True)
    for entry in (HOME / ".config").iterdir():
        if entry.name != "tunneldeck":
            (CONFIG / entry.name).symlink_to(entry)
    (CONFIG / "tunneldeck").mkdir(mode=0o700)
    (CONFIG / "tunneldeck/profiles.json").write_text(json.dumps(PROFILES, indent=2))
    PREFERENCES.parent.mkdir(parents=True, exist_ok=True)
    PREFERENCES.write_text("[tray]\nleft=window\nright=panel\n")


# the words the scenarios look for are the Brazilian Portuguese ones
LANGUAGE = {"LANG": "pt_BR.UTF-8", "LANGUAGE": "pt_BR", "LC_ALL": "pt_BR.UTF-8"}


def start_app():
    stop_app()
    env = dict(SESSION, XDG_CONFIG_HOME=str(CONFIG), QT_LINUX_ACCESSIBILITY_ALWAYS_ON="1", **LANGUAGE)
    log = open(RUN / "app.log", "a")
    subprocess.Popen([str(APP)], env=env, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                     start_new_session=True, cwd=HOME)
    check(wait(tunneldeck_pids, 5), "the app is running")
    check(wait(lambda: application("TunnelDeck"), 10), "the app shows in accessibility")
    check(wait(tray_icon, 10), "its icon is in Plasma's tray")
    time.sleep(1)


def item_service():
    pid = tunneldeck_pids()[0]
    return f"org.kde.StatusNotifierItem-{pid}-1"


def registered():
    r = sh("busctl", "--user", "get-property", "org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher",
           "org.kde.StatusNotifierWatcher", "RegisteredStatusNotifierItems", env=SESSION)
    return item_service() in r.stdout


def open_panel_by_tray():
    x, y, _ = tray_icon()
    click(x, y, "right")
    return wait(quick_panel, 3)


def open_window_by_tray():
    x, y, _ = tray_icon()
    click(x, y, "left")
    return wait(main_window, 3)


def sidebar(name):
    win = main_window()
    acc = find(app_window("TunnelDeck")[0], name=name, role="check box")
    if acc is None:
        raise Fail(f"no {name!r} in the sidebar")
    click_in_window(acc, win)
    time.sleep(0.5)


# ---- the scenarios

SCENARIOS = []


def scenario(fn):
    SCENARIOS.append(fn)
    return fn


@scenario
def startup():
    """starts with its own icon in the tray, light on the dark panel"""
    prepare_config()
    start_app()
    check(registered(), "its item is registered with Plasma's tray")
    path = shot("startup")
    x, y, e = tray_icon()
    # the brightest pixel of the icon: the glyph, not the panel
    brightest = max(sum(pixel(path, px, py)) for px in range(e.x, e.x + e.width) for py in range(e.y, e.y + e.height))
    check(brightest > 600, f"the glyph is light on the dark panel (brightest {brightest} of 765)")
    check(not any(w["taskbar"] for w in windows()), "no window opens by itself where there is a tray")


@scenario
def right_click_opens_the_panel():
    """a right click on the icon opens the quick panel by it, with the keyboard"""
    panel = open_panel_by_tray()
    check(panel, "the quick panel showed")
    x, y, e = tray_icon()
    check(panel["y"] + panel["h"] <= e.y and panel["y"] + panel["h"] >= e.y - 30,
          f"it sits just above the tray's panel (bottom {panel['y'] + panel['h']}, icon top {e.y})")
    width = kwin("OUT(workspace.virtualScreenSize.width/*END*/;")[0]
    check(panel["x"] <= x <= panel["x"] + panel["w"] or panel["x"] + panel["w"] >= width - 10,
          f"it is over the icon, or against the screen's edge (x {panel['x']}..{panel['x'] + panel['w']}, icon {x})")
    check(wait(lambda: (active() or {}).get("taskbar") is False, 2), "it has the keyboard (the active window)")
    shot("panel-open")
    words = " ".join(texts(application("TunnelDeck")))
    for name in ("Head Office", "Branch & Co", "Lab"):
        check(name in words, f"it lists {name}")


@scenario
def escape_closes_the_panel():
    if not quick_panel():
        open_panel_by_tray()
    key(ESC)
    check(wait(lambda: not quick_panel(), 2), "Esc closed it")


@scenario
def click_elsewhere_closes_the_panel():
    check(open_panel_by_tray(), "the quick panel showed")
    # the desktop, away from any window: the left edge, halfway down
    click(120, kwin("OUT(workspace.virtualScreenSize.height/*END*/;")[0] // 2 - 80)
    check(wait(lambda: not quick_panel(), 2), "a click on the desktop closed it")


@scenario
def click_on_the_icon_toggles_the_panel():
    check(open_panel_by_tray(), "the quick panel showed")
    x, y, _ = tray_icon()
    click(x, y, "right")
    time.sleep(0.8)
    check(not quick_panel(), "a second right click on the icon closed it, and did not open it again")


@scenario
def left_click_opens_the_window():
    """a click on the icon brings the window forward, active"""
    check(open_window_by_tray(), "the main window showed")
    check(wait(lambda: (active() or {}).get("taskbar"), 3), "it is the active window")
    shot("window")


@scenario
def settings_has_both_clicks():
    """both buttons are the user's to choose, as on a Mac"""
    if not main_window():
        open_window_by_tray()
    sidebar("Ajustes")
    shot("settings")
    words = texts(app_window("TunnelDeck")[0])
    check("Clique" in words and "Clique com o botão direito" in words, "Ajustes offers the click and the right click")


@scenario
def chosen_clicks_are_followed():
    """swapped in the preferences: the left button opens the panel, the right one the window"""
    PREFERENCES.write_text("[tray]\nleft=panel\nright=window\n")
    close_main_window()
    wait(lambda: not main_window(), 3)
    x, y, _ = tray_icon()
    click(x, y, "left")
    check(wait(quick_panel, 3), "the left button opened the panel")
    key(ESC)
    wait(lambda: not quick_panel(), 2)
    click(x, y, "right")
    check(wait(main_window, 3), "the right button opened the window")
    PREFERENCES.write_text("[tray]\nleft=window\nright=panel\n")


@scenario
def passwords_file():
    """created with a master password, locked, a wrong password refused, unlocked"""
    # a passwords file not made yet
    (CONFIG / "tunneldeck/secrets.json").unlink(missing_ok=True)
    start_app()
    open_window_by_tray()
    sidebar("Ajustes")
    root = app_window("TunnelDeck")[0]
    create = find(root, name="Criar…")
    check(create is not None, "the passwords file is not made yet: Criar… is offered")
    press(create)
    sheet = wait(lambda: find(application("TunnelDeck"), role="password text"), 3)
    check(sheet is not None, "the master password is asked")
    fields = [a for a in nodes(application("TunnelDeck")) if showing(a) and a.get_role_name() == "password text"]
    check(len(fields) == 2, "twice")
    type_keys(fields[0], MASTER)
    type_keys(fields[1], MASTER)
    shot("vault-create")
    press_named("Criar")
    check(wait(lambda: find(application("TunnelDeck"), contains="Aberto até"), 5), "made, and open")
    press_named("Trancar")
    check(wait(lambda: find(application("TunnelDeck"), contains="Trancado"), 3), "Trancar locks it")

    press_named("Destrancar…")
    field = wait(lambda: find(application("TunnelDeck"), role="password text"), 3)
    check(field is not None, "Destrancar… asks for the master password")
    type_keys(field, "not-the-password")
    press_named("Destrancar")
    check(wait(lambda: find(application("TunnelDeck"), contains="não é a senha-mestra"), 15),
          "a wrong password is refused")
    check(find(application("TunnelDeck"), role="password text") is not None, "and the sheet stays, to try again")
    shot("vault-wrong")
    field = find(application("TunnelDeck"), role="password text")
    type_into(field, "")
    type_keys(field, MASTER)
    press_named("Destrancar")
    check(wait(lambda: find(application("TunnelDeck"), contains="Aberto até"), 15), "the right one unlocks it")
    check(find(application("TunnelDeck"), role="password text") is None, "and the sheet is gone")
    secrets = CONFIG / "tunneldeck/secrets.json"
    check(secrets.exists() and oct(secrets.stat().st_mode & 0o777) == "0o600", "secrets.json exists, 0600")
    check(MASTER not in secrets.read_text(), "the master password is nowhere in it")


@scenario
def locked_file_asks_on_save():
    """a password saved while the passwords file is locked asks for the master password first"""
    secrets = CONFIG / "tunneldeck/secrets.json"
    if not secrets.exists():
        raise Fail("needs passwords_file first")
    if not main_window():
        open_window_by_tray()
    sidebar("Ajustes")
    press_named("Trancar")
    check(wait(lambda: find(application("TunnelDeck"), contains="Trancado"), 3), "locked")
    before = secrets.read_text()
    lab = find(app_window("TunnelDeck")[0], contains="Lab", role="list item")
    click_in_window(lab, main_window())
    key(CTRL, DIGIT[4])
    field = wait(lambda: find(app_window("TunnelDeck")[0], name="Senha", role="password text"), 3)
    type_keys(field, LAB_SECRET)
    press_named("Salvar")
    prompt = wait(lambda: [a for a in nodes(application("TunnelDeck")) if showing(a)
                           and a.get_role_name() == "password text" and a.get_name() != "Senha"], 5)
    check(prompt, "the master password is asked")
    shot("locked-save")
    type_keys(prompt[0], MASTER)
    press_named("Destrancar")
    check(wait(lambda: find(app_window("TunnelDeck")[0], name="Salvo."), 15), "then it is saved")
    after = secrets.read_text()
    check(after != before and "e2e-lab" in after, "in the passwords file, under the connection's name")
    check(LAB_SECRET not in after, "encrypted")


def color_scheme():
    """the session's, as Plasma's settings say"""
    r = sh("kreadconfig6", "--file", "kdeglobals", "--group", "General", "--key", "ColorScheme", env=SESSION)
    return r.stdout.strip() or "BreezeLight"


@scenario
def theme_follows_plasma():
    """dark and back: the window follows; the icon stays light on the panel"""
    if not main_window():
        open_window_by_tray()
    sidebar("Ajustes")
    win = main_window()
    scheme = color_scheme()
    if "Dark" in scheme:
        raise Fail(f"needs a light color scheme to start from ({scheme})")
    before = shot("theme-light")
    spot = (win["cx"] + 600, win["cy"] + 40)
    light = sum(pixel(before, *spot))
    try:
        sh("plasma-apply-colorscheme", "BreezeDark", env=SESSION)
        time.sleep(2.5)
        after = shot("theme-dark")
        dark = sum(pixel(after, *spot))
        check(dark < light - 200, f"the window went dark ({light} to {dark})")
        x, y, e = tray_icon()
        brightest = max(sum(pixel(after, px, py)) for px in range(e.x, e.x + e.width) for py in range(e.y, e.y + e.height))
        check(brightest > 600, f"the icon is still light ({brightest})")
    finally:
        sh("plasma-apply-colorscheme", scheme, env=SESSION)
        time.sleep(2.5)
    back = shot("theme-back")
    check(sum(pixel(back, *spot)) > light - 60, "and light again")


@scenario
def closing_the_window_keeps_the_app():
    if not main_window():
        open_window_by_tray()
    close_main_window()
    check(wait(lambda: not main_window(), 3), "the window closed")
    time.sleep(1)
    check(tunneldeck_pids(), "the app goes on, in the tray")
    check(registered(), "with its icon")


@scenario
def one_instance():
    env = dict(SESSION, XDG_CONFIG_HOME=str(CONFIG), **LANGUAGE)
    r = sh(APP, env=env, timeout=15)
    check("already running" in r.stderr + r.stdout, "a second copy says so and quits")
    check(len(tunneldeck_pids()) == 1, "one copy runs")


def keyring_items(profile):
    """TunnelDeck's items for a profile in the session's keyring (Secret Service)"""
    service = Secret.Service.get_sync(Secret.ServiceFlags.NONE, None)
    return service.search_sync(None, {"application": SERVICE, "profile": profile},
                               Secret.SearchFlags.ALL | Secret.SearchFlags.LOAD_SECRETS, None)


@scenario
def keyring():
    """chosen in Ajustes, the session's keyring keeps a connection's password"""
    for item in keyring_items("e2e-lab"):
        item.delete_sync(None)
    prepare_config()
    start_app()
    open_window_by_tray()
    sidebar("Ajustes")
    win = main_window()
    choice = find(app_window("TunnelDeck")[0], name="Arquivo de Senhas", role="filler")
    check(choice is not None, "Ajustes says where the passwords are kept: the passwords file")
    e = choice.get_extents(Atspi.CoordType.WINDOW)
    click(win["cx"] + e.x + e.width / 4, win["cy"] + e.y + e.height / 2)
    saved = lambda: json.loads((CONFIG / "tunneldeck/profiles.json").read_text())["settings"].get("secrets")
    # the keyring is what holds when profiles.json says nothing
    check(wait(lambda: saved() in (None, "keyring"), 3), "a click on Chaveiro keeps them in the keyring")
    lab = find(app_window("TunnelDeck")[0], contains="Lab", role="list item")
    click_in_window(lab, main_window())
    key(CTRL, DIGIT[4])
    field = wait(lambda: find(app_window("TunnelDeck")[0], name="Senha", role="password text"), 3)
    check(field is not None, "the Lab's Configuração asks for its password")
    type_keys(field, LAB_SECRET)
    press_named("Salvar")
    check(wait(lambda: find(app_window("TunnelDeck")[0], name="Salvo."), 5), "saved")
    shot("keyring-saved")
    try:
        items = keyring_items("e2e-lab")
        fields = sorted(i.get_attributes().get("field") for i in items)
        check(fields == ["password"], f"the keyring has the password, and nothing else ({fields})")
        check(items[0].get_secret().get_text() == LAB_SECRET, "as typed")
        check(LAB_SECRET not in (CONFIG / "tunneldeck/profiles.json").read_text(), "and profiles.json does not")
    finally:
        for item in keyring_items("e2e-lab"):
            item.delete_sync(None)
    check(not keyring_items("e2e-lab"), "the test's item is gone from the keyring")


@scenario
def notices():
    """the desktop's notifications: shown, withdrawn, text kept as text, a click heard"""
    test = BUILD / "app/tests/tst_app"
    env = dict(SESSION, TD_DESKTOP_NOTIFY="1", QT_QPA_PLATFORM="offscreen")
    out = open(RUN / "notices.log", "w")
    proc = subprocess.Popen([str(test), "desktopNotices"], env=env, stdout=out, stderr=subprocess.STDOUT)
    shell = lambda: application("plasmashell")
    check(wait(lambda: find(shell(), contains="Lab went down"), 6), "the notice shows")
    shot("notice")
    check(wait(lambda: not find(shell(), contains="Lab went down"), 8), "withdrawn, it goes away")
    title = wait(lambda: find(shell(), contains="Branch & Co went down"), 8)
    check(title, "a name with & shows as it is")
    # Plasma does not tell the body through accessibility: the print shows
    # it, "<b>Not bold</b> & plain" as typed
    shot("notice-text")
    e = title.get_extents(Atspi.CoordType.SCREEN)
    click(e.x + e.width / 2, e.y + e.height / 2)
    try:
        code = proc.wait(timeout=45)
    except subprocess.TimeoutExpired:
        proc.kill()
        code = None
    out.close()
    log = (RUN / "notices.log").read_text(errors="replace")
    check(code == 0 and "PASS   : TestApp::desktopNotices()" in log, "the click reached the app, with its connection")


# ---- the run

def seat_session():
    """the logind session on the screen: the one with a seat"""
    for line in sh("loginctl", "list-sessions", "--no-legend").stdout.splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[1] == str(os.getuid()) and cols[3].startswith("seat"):
            return cols[0]
    return None


def screen_locked():
    session = seat_session()
    return session is not None and sh("loginctl", "show-session", session, "-p", "LockedHint",
                                      "--value").stdout.strip() == "yes"


def main():
    wanted = sys.argv[1:]
    if screen_locked():
        # nothing shows on a locked screen: no prints, no clicks
        print("the screen is locked: unlock it, then run the tests again")
        return 2
    if RUN.exists():
        shutil.rmtree(RUN)
    SHOTS.mkdir(parents=True)
    saved = PREFERENCES.read_text() if PREFERENCES.exists() else None
    was_running = bool(tunneldeck_pids())
    a11y = sh("busctl", "--user", "get-property", "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Status", "IsEnabled",
              env=SESSION).stdout.strip()
    # Plasma tells where its icons are through its own accessibility
    sh("busctl", "--user", "set-property", "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Status", "IsEnabled", "b",
       "true", env=SESSION)
    time.sleep(1)
    failed = []
    try:
        for fn in SCENARIOS:
            if wanted and fn.__name__ not in wanted:
                continue
            print(f"\n== {fn.__name__}: {(fn.__doc__ or '').strip()}", flush=True)
            try:
                fn()
            except Fail as e:
                failed.append(fn.__name__)
                print(f"    FAIL: {e}", flush=True)
                shot(f"fail-{fn.__name__}")
            except Exception:
                failed.append(fn.__name__)
                traceback.print_exc()
                shot(f"error-{fn.__name__}")
    finally:
        stop_app()
        if saved is None:
            PREFERENCES.unlink(missing_ok=True)
        else:
            PREFERENCES.write_text(saved)
        if a11y.endswith("false"):
            sh("busctl", "--user", "set-property", "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Status", "IsEnabled",
               "b", "false", env=SESSION)
        if was_running:
            # again as the session would start it, with the user's settings
            subprocess.Popen([str(APP)], env=SESSION, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, start_new_session=True, cwd=HOME)
    print("\n" + ("all passed" if not failed else "FAILED: " + ", ".join(failed)), flush=True)
    log = (RUN / "app.log").read_text(errors="replace") if (RUN / "app.log").exists() else ""
    print("\n-- app.log --\n" + (log or "(empty)"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
