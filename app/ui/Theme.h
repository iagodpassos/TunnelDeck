#pragma once

#include <QColor>
#include <QFont>
#include <QPalette>
#include <QString>
#include <QStringList>

#include <utility>

class QWidget;

// The colors and type of the interface, in light and in dark.
//
// A state is always said in words too: its color only helps.
namespace Theme {

enum class Tone {
    Idle,    // nothing going on
    Busy,    // on its way up or down
    Input,   // waiting for the user: a code, an approval
    Up,      // connected
    Again,   // reconnecting
    Failed,  // over, with a reason
    Warning, // something left behind, or not quite right
};

struct Surfaces
{
    QColor window;   // the main surface
    QColor sidebar;  // and the one beside it
    QColor card;     // raised on top of either
    QColor sunken;   // fields, chips, the off switch
    QColor line;     // hairlines around cards
    QColor text;
    QColor text2;    // secondary
    QColor text3;    // the faintest that is still read
    QColor accent;   // buttons, selection, switches on
    QColor hover;
    QColor selection;
};

// From the widget's palette, so that it follows the system and tests can
// pick.
bool isDark(const QWidget *widget);
const Surfaces &surfaces(bool dark);
// A whole palette in those colors, for a desktop that asks for dark but
// gives Qt no palette to match (GNOME).
QPalette palette(bool dark);

// For dots, rings and bars.
QColor fill(Tone tone, bool dark);
// For words in that tone.
QColor ink(Tone tone, bool dark);
// Behind those words.
QColor tint(Tone tone, bool dark);

// A connection's own pair of colors, the same for it every time.
std::pair<QColor, QColor> identity(const QString &key);

// Up to two letters for a connection's avatar. Words every name in
// `names` starts with are skipped: they tell none of them apart.
QString initials(const QString &name, const QStringList &names = {});

// The application's font, scaled and weighted.
QFont font(qreal scale = 1.0, int weight = QFont::Normal);
// The monospaced one, for addresses and codes.
QFont mono(qreal scale = 1.0, int weight = QFont::Normal);

} // namespace Theme
