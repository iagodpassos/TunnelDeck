#pragma once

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

} // namespace Platform
