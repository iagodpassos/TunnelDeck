#pragma once

#include <QColor>
#include <QPoint>
#include <QString>

#include <functional>

class QMenu;
class QWidget;

// The few things Qt does not do for an app that lives in the tray.
namespace Platform {

// Keeps the app out of the Dock and the app switcher, whatever windows it
// opens.
void becomeTrayApp();

// In the Dock and the app switcher, with the menu bar, while the main window
// is open; out of them again as soon as it closes. An app in the Dock with
// no window is one that tools like Hammerspoon's "quit apps without windows"
// would quit.
void showInDock(bool shown);

// The menu with the search field that finds any item in the menu bar.
void setHelpMenu(QMenu *menu);
// The menu that lists the windows.
void setWindowsMenu(QMenu *menu);

// Brings the app's windows to the front; an app without a Dock icon is not
// activated by opening one.
void activate();

// Shows a window in front of every app's, and activates the app if macOS
// lets it. Since macOS 14 an app is activated only when the one in front
// gives way, and a password dialog or 1Password, just closed, does not: the
// window would stay behind whatever is in front.
void bringToFront(QWidget *window);

// The window kind of the panel that opens by the tray icon.
Qt::WindowFlags trayPanelFlags();
// Readies that panel, before it first shows. On Wayland, where an app does
// not say where its windows go, it becomes a layer of the desktop's
// (layer-shell, which Plasma has), which can be put by the icon.
void prepareTrayPanel(QWidget *panel);
// Puts it by the click on the tray icon at `at`, in global coordinates,
// when it is such a layer; false: the caller moves it itself.
bool placeByTray(QWidget *panel, QPoint at);

// Calls `then` on every click over another app, until stopWatching() gets
// what this returned. Only where the system does not do that for a popup.
void *watchClicksElsewhere(std::function<void()> then);
void stopWatching(void *watch);

// Calls `changed` with whether there is a way to the internet, now and
// on each change, on the main thread. Where it cannot tell, it never calls.
void watchNetwork(std::function<void(bool online)> changed);

// Calls `changed` with whether the desktop asks apps to be dark, as soon as
// it says and on each change: its setting in the desktop portal, which GNOME
// and Plasma both keep. Where Qt's palette already follows the system (the
// Mac), it never calls.
void watchColorScheme(std::function<void(bool dark)> changed);

// The color of the tray icon's glyph: the text's on the desktop's panel,
// which need not be the windows' (Plasma's own panel is dark over light
// windows, GNOME's top bar is dark whatever the apps are). On the Mac, black:
// the icon is a template image, which macOS colors.
QColor trayColor();

// Whether the app opens when the user logs in.
enum class LoginItem {
    // not here, or not from this copy: the tests, a build
    Unsupported,
    Off,
    On,
    // on, once the user allows it in System Settings
    NeedsApproval,
};
LoginItem loginItem();
// Empty, or what went wrong.
QString setLoginItem(bool on);
// Opens the system's list of login items.
void showLoginItems();

// The person asked the system for less motion on the screen.
bool reducesMotion();

} // namespace Platform
