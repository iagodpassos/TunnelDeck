#pragma once

#include "Notices.h"

#include <QDateTime>

// The app's own choices. What the command line shares with it, the profiles
// and their settings, is in profiles.json instead.
namespace Preferences {

// the file they are kept in, for what keeps counts of its own there
QString path();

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

// when the user last disconnected a connection kept up in its hours: left
// alone until they end; invalid when it is not
QDateTime keepUpPaused(const QString &id);
void setKeepUpPaused(const QString &id, const QDateTime &at);

// whether the app was put among the login items on its first start
bool loginItemOffered();
void setLoginItemOffered();

} // namespace Preferences
