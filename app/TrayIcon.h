#pragma once

#include <QIcon>

// The tray icon, drawn at run time so that it is sharp at any scale.
namespace TrayIcon {

enum class Kind {
    Idle,      // nothing connected: an outlined shield
    Connected, // a filled shield
    Attention, // a filled shield with an exclamation mark
};

// `others` is how many connections there are besides the primary; from one
// on, the number is shown next to the shield.
QIcon make(Kind kind, int others = 0);

} // namespace TrayIcon
