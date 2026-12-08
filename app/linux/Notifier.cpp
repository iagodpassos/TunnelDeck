#include "Notifier.h"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QHash>
#include <QIcon>
#include <QImage>

#include <optional>

using namespace Qt::StringLiterals;

namespace {

const QString Service = u"org.freedesktop.Notifications"_s;
const QString Path = u"/org/freedesktop/Notifications"_s;
// the name of the app's .desktop file and icon
const QString AppId = u"io.github.iagodpassos.tunneldeck"_s;

// The desktop's notifications, over D-Bus: those of Plasma and of GNOME. A
// newer notice with the same id takes the place of the one shown; a click on
// it leads where the notice says.
class Desktop : public QObject
{
    Q_OBJECT

public:
    explicit Desktop(Notifier *owner)
        : QObject(owner), m_owner(owner)
    {
        QDBusConnection bus = QDBusConnection::sessionBus();
        bus.connect(Service, Path, Service, u"ActionInvoked"_s, this, SLOT(actionInvoked(uint, QString)));
        bus.connect(Service, Path, Service, u"NotificationClosed"_s, this, SLOT(closed(uint, uint)));
    }

    void post(const Notice &notice)
    {
        QDBusConnection bus = QDBusConnection::sessionBus();
        if (!bus.isConnected()) {
            emit m_owner->fallback(notice.title, notice.body);
            return;
        }
        QVariantMap hints{
            {u"desktop-entry"_s, AppId},
            {u"category"_s, notice.kind == Notice::Kind::Trouble ? u"network.error"_s : u"network"_s},
        };
        if (notice.kind == Notice::Kind::Activity)
            // as asked: no sound for it
            hints.insert(u"suppress-sound"_s, true);
        if (const QVariant image = icon(); image.isValid())
            hints.insert(u"image-data"_s, image);
        QDBusMessage call = QDBusMessage::createMethodCall(Service, Path, Service, u"Notify"_s);
        call << u"TunnelDeck"_s << m_shown.value(notice.id, 0u) << AppId
             << notice.title << body(notice.body)
             // the "default" action is a click on the notification itself
             << QStringList{u"default"_s, QCoreApplication::translate("TrayController", "Open TunnelDeck")}
             << hints << -1;
        auto *pending = new QDBusPendingCallWatcher(bus.asyncCall(call), this);
        connect(pending, &QDBusPendingCallWatcher::finished, this, [this, notice](QDBusPendingCallWatcher *done) {
            done->deleteLater();
            const QDBusPendingReply<uint> reply = *done;
            if (reply.isError()) {
                // no notification server: the tray icon shows it
                emit m_owner->fallback(notice.title, notice.body);
                return;
            }
            m_shown.insert(notice.id, reply.value());
            m_notices.insert(reply.value(), notice);
        });
    }

    void withdraw(const QStringList &ids)
    {
        for (const QString &id : ids) {
            const uint shown = m_shown.take(id);
            if (shown == 0)
                continue;
            m_notices.remove(shown);
            QDBusMessage call = QDBusMessage::createMethodCall(Service, Path, Service, u"CloseNotification"_s);
            call << shown;
            QDBusConnection::sessionBus().asyncCall(call);
        }
    }

private slots:
    void actionInvoked(uint id, const QString &action)
    {
        const auto notice = m_notices.constFind(id);
        if (action == u"default" && notice != m_notices.cend())
            emit m_owner->clicked(notice->key, notice->profileId, int(notice->action));
    }

    void closed(uint id, uint)
    {
        const auto notice = m_notices.constFind(id);
        if (notice == m_notices.cend())
            return;
        m_shown.remove(notice->id);
        m_notices.erase(notice);
    }

private:
    // TunnelDeck's own picture, where the icon theme does not have it (a
    // copy not installed): else the desktop shows a blank page
    static QVariant icon()
    {
        if (QIcon::hasThemeIcon(AppId) || QGuiApplication::windowIcon().isNull())
            return {};
        const QImage image =
            QGuiApplication::windowIcon().pixmap(QSize(64, 64)).toImage().convertToFormat(QImage::Format_RGBA8888);
        QDBusArgument arg;
        arg.beginStructure();
        arg << image.width() << image.height() << int(image.bytesPerLine()) << true << 8 << 4
            << QByteArray(reinterpret_cast<const char *>(image.constBits()), image.sizeInBytes());
        arg.endStructure();
        return QVariant::fromValue(arg);
    }

    // Plasma and GNOME read the body as markup: a name like "Smith & Co"
    // must stay text
    QString body(const QString &text) const
    {
        if (!m_markup.has_value()) {
            QDBusMessage call = QDBusMessage::createMethodCall(Service, Path, Service, u"GetCapabilities"_s);
            const QDBusMessage reply = QDBusConnection::sessionBus().call(call, QDBus::Block, 1000);
            m_markup = reply.type() == QDBusMessage::ReplyMessage && !reply.arguments().isEmpty()
                && reply.arguments().constFirst().toStringList().contains(u"body-markup"_s);
        }
        return *m_markup ? text.toHtmlEscaped() : text;
    }

    Notifier *m_owner;
    mutable std::optional<bool> m_markup;
    // each notice's id, and what the server calls the one it shows
    QHash<QString, uint> m_shown;
    QHash<uint, Notice> m_notices;
};

} // namespace

Notifier::Notifier(QObject *parent)
    : QObject(parent), m_native(new Desktop(this))
{
}

Notifier::~Notifier() = default;

void Notifier::post(const Notice &notice)
{
    m_last = notice;
    static_cast<Desktop *>(m_native)->post(notice);
}

void Notifier::withdraw(const QStringList &ids)
{
    static_cast<Desktop *>(m_native)->withdraw(ids);
}

void Notifier::apply(const Notices::Changes &changes)
{
    withdraw(changes.withdrawn);
    for (const Notice &n : changes.posted)
        post(n);
}

void Notifier::fallbackClicked()
{
    if (!m_last.key.isEmpty())
        emit clicked(m_last.key, m_last.profileId, int(m_last.action));
}

#include "Notifier.moc"
