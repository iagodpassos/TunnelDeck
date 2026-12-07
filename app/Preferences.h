#pragma once

#include "Notices.h"

// The app's own choices. What the command line shares with it, the profiles
// and their settings, is in profiles.json instead.
namespace Preferences {

// whether notices of this kind are shown; all are, until turned off
bool notifies(Notice::Kind kind);
void setNotifies(Notice::Kind kind, bool on);

// drops the notices the user turned off
void filter(Notices::Changes &changes);

// what a click on the tray icon opens; the right button's only on a Mac,
// where nothing else claims it
enum class Click { Window, Panel };
Click onClick(bool right);
void setOnClick(bool right, Click what);

} // namespace Preferences
