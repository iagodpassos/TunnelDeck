#pragma once

#include <QIcon>

// The tray icon, drawn at run time so that it is sharp at any scale. It is
// a template image on macOS: the state is told by its shape.
namespace TrayIcon {

enum class Kind {
    Idle,      // nothing connected: an outlined shield
    Connected, // a filled shield
    Busy,      // a shield filling up, frame by frame
    Input,     // a filled shield with three dots that breathe: the user is needed
    Attention, // a filled shield with an exclamation mark
};

// The frames of the animated kinds.
constexpr int BusyFrames = 8;
constexpr int InputFrames = 2;

// `count` is how many connections are up; from one on, the number is shown
// next to the shield.
QIcon make(Kind kind, int count = 0, int frame = 0);

int frames(Kind kind);

} // namespace TrayIcon
