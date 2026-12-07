#include "Preferences.h"

#include <QSettings>
#include <QStandardPaths>

using namespace Qt::StringLiterals;

namespace {

// a file of its own, beside profiles.json, rather than the system's
// defaults: easy to find, to back up and to reset
QString file()
{
    return QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + u"/preferences.ini"_s;
}

QString key(Notice::Kind kind)
{
    switch (kind) {
    case Notice::Kind::Input:
        return u"notify/input"_s;
    case Notice::Kind::Trouble:
        return u"notify/trouble"_s;
    case Notice::Kind::Back:
        return u"notify/back"_s;
    }
    return {};
}

} // namespace

bool Preferences::notifies(Notice::Kind kind)
{
    return QSettings(file(), QSettings::IniFormat).value(key(kind), true).toBool();
}

void Preferences::setNotifies(Notice::Kind kind, bool on)
{
    QSettings(file(), QSettings::IniFormat).setValue(key(kind), on);
}

void Preferences::filter(Notices::Changes &changes)
{
    changes.posted.removeIf([](const Notice &n) { return !notifies(n.kind); });
}

Preferences::Click Preferences::onClick(bool right)
{
    // the window on a click, the quick panel on a right click
    const QString value = QSettings(file(), QSettings::IniFormat)
                              .value(right ? u"tray/right"_s : u"tray/left"_s, right ? u"panel"_s : u"window"_s)
                              .toString();
    return value == u"panel" ? Click::Panel : Click::Window;
}

void Preferences::setOnClick(bool right, Click what)
{
    QSettings(file(), QSettings::IniFormat)
        .setValue(right ? u"tray/right"_s : u"tray/left"_s, what == Click::Panel ? u"panel"_s : u"window"_s);
}
