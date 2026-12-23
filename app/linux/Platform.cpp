#include "Platform.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusVariant>
#include <QGuiApplication>
#include <QMetaType>
#include <QPalette>
#include <QScreen>
#include <QSettings>
#include <QStandardPaths>
#include <QWidget>
#include <QWindow>

#include <algorithm>

#ifdef TUNNELDECK_LAYER_SHELL
#include <LayerShellQt/Window>
#endif

using namespace Qt::StringLiterals;

void Platform::becomeTrayApp() {}

// the menu bar is in the window; the desktop has its own ways for the rest
void Platform::showInDock(bool) {}

void Platform::setHelpMenu(QMenu *) {}

void Platform::setWindowsMenu(QMenu *) {}

void Platform::activate() {}

void Platform::bringToFront(QWidget *window)
{
    window->setWindowState(window->windowState() & ~Qt::WindowMinimized);
    window->show();
    window->raise();
    window->activateWindow();
}

namespace {

bool onWayland()
{
    return QGuiApplication::platformName().startsWith(u"wayland");
}

} // namespace

Qt::WindowFlags Platform::trayPanelFlags()
{
    // a popup there needs a window of the app to hang from, and shows by it:
    // a window of its own, then, which the desktop places
    if (onWayland())
        return Qt::Tool | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint;
    return Qt::Popup | Qt::FramelessWindowHint;
}

#ifdef TUNNELDECK_LAYER_SHELL

void Platform::prepareTrayPanel(QWidget *panel)
{
    if (!onWayland())
        return;
    panel->winId();
    // before it is ever shown: it is a layer from its first time on
    auto *layer = LayerShellQt::Window::get(panel->windowHandle());
    layer->setLayer(LayerShellQt::Window::LayerTop);
    // given the keyboard when it shows, and losing it to a click elsewhere,
    // which closes it
    layer->setKeyboardInteractivity(LayerShellQt::Window::KeyboardInteractivityOnDemand);
    layer->setScope(u"tunneldeck-panel"_s);
    layer->setExclusiveZone(0);
}

bool Platform::placeByTray(QWidget *panel, QPoint at)
{
    if (!onWayland() || !panel->windowHandle())
        return false;
    using Layer = LayerShellQt::Window;
    Layer *layer = Layer::get(panel->windowHandle());
    if (!layer)
        return false;
    QScreen *screen = QGuiApplication::screenAt(at);
    if (!screen)
        screen = QGuiApplication::primaryScreen();
    panel->windowHandle()->setScreen(screen);
    // anchored to the screen's edge nearest the click, where the tray's
    // panel is: the desktop keeps it off that panel (its exclusive zone)
    const QRect area = screen->geometry();
    const QSize size = panel->size();
    constexpr int Gap = 6;
    const int toTop = at.y() - area.top();
    const int toBottom = area.bottom() - at.y();
    const int toLeft = at.x() - area.left();
    const int toRight = area.right() - at.x();
    const int nearest = std::min({toTop, toBottom, toLeft, toRight});
    if (nearest == toTop || nearest == toBottom) {
        const int left = std::clamp(toLeft - size.width() / 2, Gap, qMax(Gap, area.width() - size.width() - Gap));
        layer->setAnchors(Layer::Anchors(Layer::AnchorLeft) | (nearest == toTop ? Layer::AnchorTop : Layer::AnchorBottom));
        layer->setMargins(QMargins(left, Gap, 0, Gap));
    } else {
        const int top = std::clamp(toTop - size.height() / 2, Gap, qMax(Gap, area.height() - size.height() - Gap));
        layer->setAnchors(Layer::Anchors(Layer::AnchorTop) | (nearest == toLeft ? Layer::AnchorLeft : Layer::AnchorRight));
        layer->setMargins(QMargins(Gap, top, Gap, 0));
    }
    return true;
}

#else

void Platform::prepareTrayPanel(QWidget *) {}

bool Platform::placeByTray(QWidget *, QPoint)
{
    return false;
}

#endif

void *Platform::watchClicksElsewhere(std::function<void()>)
{
    return nullptr;
}

void Platform::stopWatching(void *) {}

// for now: the desktops each have their own way
void Platform::watchNetwork(std::function<void(bool)>) {}

namespace {

const QString Portal = u"org.freedesktop.portal.Desktop"_s;
const QString PortalPath = u"/org/freedesktop/portal/desktop"_s;
const QString Settings = u"org.freedesktop.portal.Settings"_s;
const QString Appearance = u"org.freedesktop.appearance"_s;
const QString ColorScheme = u"color-scheme"_s;

// The portal's word for the color scheme: 1 is dark, 2 light, 0 no
// preference. Read() wraps it in one more variant than ReadOne().
class SchemeWatch : public QObject
{
    Q_OBJECT

public:
    explicit SchemeWatch(std::function<void(bool)> changed)
        : QObject(QCoreApplication::instance()), m_changed(std::move(changed))
    {
    }

    void report(QVariant value)
    {
        while (value.metaType() == QMetaType::fromType<QDBusVariant>())
            value = qvariant_cast<QDBusVariant>(value).variant();
        bool ok = false;
        const uint scheme = value.toUInt(&ok);
        if (ok)
            m_changed(scheme == 1);
    }

public slots:
    void settingChanged(const QString &space, const QString &key, const QDBusVariant &value)
    {
        if (space == Appearance && key == ColorScheme)
            report(QVariant::fromValue(value));
    }

private:
    std::function<void(bool)> m_changed;
};

} // namespace

void Platform::watchColorScheme(std::function<void(bool dark)> changed)
{
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected())
        return;
    auto *watch = new SchemeWatch(std::move(changed));
    bus.connect(Portal, PortalPath, Settings, u"SettingChanged"_s, watch,
                SLOT(settingChanged(QString, QString, QDBusVariant)));
    // ReadOne, or Read where the portal is older than it; a desktop without
    // the portal, or without the setting, leaves the palette alone
    const auto read = [bus, watch](const QString &method, const std::function<void()> &otherwise) {
        QDBusMessage call = QDBusMessage::createMethodCall(Portal, PortalPath, Settings, method);
        call << Appearance << ColorScheme;
        auto *pending = new QDBusPendingCallWatcher(bus.asyncCall(call), watch);
        QObject::connect(pending, &QDBusPendingCallWatcher::finished, watch,
                         [watch, otherwise](QDBusPendingCallWatcher *answered) {
                             answered->deleteLater();
                             const QDBusMessage reply = answered->reply();
                             if (reply.type() == QDBusMessage::ReplyMessage && !reply.arguments().isEmpty())
                                 watch->report(reply.arguments().constFirst());
                             else if (otherwise)
                                 otherwise();
                         });
    };
    read(u"ReadOne"_s, [read] { read(u"Read"_s, nullptr); });
}

namespace {

// "r,g,b" in a KDE file, which QSettings reads as a list
QColor kdeColor(const QVariant &value)
{
    const QStringList parts = value.toStringList();
    if (parts.size() < 3)
        return {};
    QColor color(parts[0].trimmed().toInt(), parts[1].trimmed().toInt(), parts[2].trimmed().toInt());
    return color.isValid() ? color : QColor();
}

// The text on Plasma's panel, from its style's own colors. A style without
// them (Breeze's "default") follows the color scheme, as the windows do: an
// invalid color, then.
QColor plasmaPanelText()
{
    const QString config = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
    // the user's choice, else the global theme's
    QString style;
    for (const QString &path : {config + u"/plasmarc"_s, config + u"/kdedefaults/plasmarc"_s}) {
        style = QSettings(path, QSettings::IniFormat).value(u"Theme/name"_s).toString();
        if (!style.isEmpty())
            break;
    }
    if (style.isEmpty() || style.contains(u'/'))
        style = u"default"_s;
    const QString colors =
        QStandardPaths::locate(QStandardPaths::GenericDataLocation, u"plasma/desktoptheme/"_s + style + u"/colors"_s);
    if (colors.isEmpty())
        return {};
    return kdeColor(QSettings(colors, QSettings::IniFormat).value(u"Colors:Window/ForegroundNormal"_s));
}

} // namespace

QColor Platform::trayColor()
{
    const QStringList desktops = qEnvironmentVariable("XDG_CURRENT_DESKTOP").split(u':');
    QColor color;
    if (desktops.contains(u"KDE"_s))
        color = plasmaPanelText();
    else if (desktops.contains(u"GNOME"_s))
        // its top bar, where an extension shows the icon, is dark in light
        // mode too
        color = QColor(0xf6, 0xf5, 0xf4);
    return color.isValid() ? color : QGuiApplication::palette().color(QPalette::WindowText);
}

Platform::LoginItem Platform::loginItem()
{
    return LoginItem::Unsupported;
}

QString Platform::setLoginItem(bool)
{
    return QStringLiteral("not supported here");
}

void Platform::showLoginItems() {}

bool Platform::reducesMotion()
{
    return false;
}

#include "Platform.moc"
