#pragma once

#include <functional>

class QMenu;
class QRect;
class QWidget;

// The few things Qt does not do for an app that lives in the tray.
namespace Platform {

// Keeps the app out of the Dock and the app switcher, whatever windows it
// opens.
void becomeTrayApp();

// Brings the app's windows to the front; an app without a Dock icon is not
// activated by opening one.
void activate();

// Shows a window in front of every app's, and activates the app if macOS
// lets it. Since macOS 14 an app is activated only when the one in front
// gives way, and a password dialog or 1Password, just closed, does not: the
// window would stay behind whatever is in front.
void bringToFront(QWidget *window);

// Whether a mouse button is held down, over any app.
bool mouseButtonsDown();

// Shows `menu` under `anchor`, the tray icon in global coordinates, or by the
// pointer for a null rectangle; on a Mac as a menu of the system's own, which
// is back once it closes.
void popUpMenu(QMenu *menu, const QRect &anchor);

// Calls `then` on every click over another app, until stopWatching() gets
// what this returned. Only where the system does not do that for a popup.
void *watchClicksElsewhere(std::function<void()> then);
void stopWatching(void *watch);

} // namespace Platform
