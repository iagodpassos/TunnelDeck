#include "StatusNotifier.h"

#include <QCoreApplication>
#include <QDBusAbstractAdaptor>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusServiceWatcher>
#include <QDBusVariant>
#include <QImage>
#include <QPixmap>
#include <QtEndian>

using namespace Qt::StringLiterals;

namespace {

const QString Watcher = u"org.kde.StatusNotifierWatcher"_s;
const QString WatcherPath = u"/StatusNotifierWatcher"_s;
const QString ItemPath = u"/StatusNotifierItem"_s;

} // namespace

// A picture as the protocol has it: ARGB32, each pixel in network byte
// order.
struct SniPixmap
{
    int width = 0;
    int height = 0;
    QByteArray bytes;
};
using SniPixmaps = QList<SniPixmap>;

struct SniToolTip
{
    QString icon;
    SniPixmaps image;
    QString title;
    QString text;
};

Q_DECLARE_METATYPE(SniPixmap)
Q_DECLARE_METATYPE(SniToolTip)

QDBusArgument &operator<<(QDBusArgument &arg, const SniPixmap &p)
{
    arg.beginStructure();
    arg << p.width << p.height << p.bytes;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, SniPixmap &p)
{
    arg.beginStructure();
    arg >> p.width >> p.height >> p.bytes;
    arg.endStructure();
    return arg;
}

QDBusArgument &operator<<(QDBusArgument &arg, const SniToolTip &t)
{
    arg.beginStructure();
    arg << t.icon << t.image << t.title << t.text;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, SniToolTip &t)
{
    arg.beginStructure();
    arg >> t.icon >> t.image >> t.title >> t.text;
    arg.endStructure();
    return arg;
}

class StatusNotifier::Data
{
public:
    QString service;
    SniPixmaps icon;
    SniToolTip toolTip;
    QString status = u"Active"_s;
    bool shown = false;
    class StatusNotifierAdaptor *adaptor = nullptr;
};

// What the tray reads and calls, under the protocol's names.
class StatusNotifierAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.kde.StatusNotifierItem")
    Q_PROPERTY(QString Category READ category CONSTANT)
    Q_PROPERTY(QString Id READ id CONSTANT)
    Q_PROPERTY(QString Title READ title CONSTANT)
    Q_PROPERTY(QString Status READ status)
    Q_PROPERTY(int WindowId READ windowId CONSTANT)
    Q_PROPERTY(QString IconThemePath READ none CONSTANT)
    Q_PROPERTY(QString IconName READ none CONSTANT)
    Q_PROPERTY(SniPixmaps IconPixmap READ iconPixmap)
    Q_PROPERTY(QString OverlayIconName READ none CONSTANT)
    Q_PROPERTY(SniPixmaps OverlayIconPixmap READ noPixmaps CONSTANT)
    Q_PROPERTY(QString AttentionIconName READ none CONSTANT)
    Q_PROPERTY(SniPixmaps AttentionIconPixmap READ iconPixmap)
    Q_PROPERTY(QString AttentionMovieName READ none CONSTANT)
    Q_PROPERTY(SniToolTip ToolTip READ toolTip)
    Q_PROPERTY(bool ItemIsMenu READ itemIsMenu CONSTANT)
    Q_PROPERTY(QDBusObjectPath Menu READ menu CONSTANT)

public:
    explicit StatusNotifierAdaptor(StatusNotifier *owner)
        : QDBusAbstractAdaptor(owner), m_owner(owner)
    {
    }

    QString category() const { return u"ApplicationStatus"_s; }
    QString id() const { return u"tunneldeck"_s; }
    QString title() const { return u"TunnelDeck"_s; }
    QString status() const { return m_owner->d->status; }
    int windowId() const { return 0; }
    QString none() const { return {}; }
    SniPixmaps iconPixmap() const { return m_owner->d->icon; }
    SniPixmaps noPixmaps() const { return {}; }
    SniToolTip toolTip() const { return m_owner->d->toolTip; }
    bool itemIsMenu() const { return false; }
    // no menu: the tray calls ContextMenu() on a right click instead
    QDBusObjectPath menu() const { return QDBusObjectPath(u"/NO_DBUSMENU"_s); }

public slots:
    void Activate(int x, int y) { emit m_owner->clicked({x, y}); }
    // the middle button
    void SecondaryActivate(int x, int y) { emit m_owner->clicked({x, y}); }
    void ContextMenu(int x, int y) { emit m_owner->rightClicked({x, y}); }
    void Scroll(int, const QString &) {}
    // what lets a window of the app come forward on Wayland, given before
    // the click; Qt takes it from there when a window asks to be active
    void ProvideXdgActivationToken(const QString &token) { qputenv("XDG_ACTIVATION_TOKEN", token.toUtf8()); }

signals:
    void NewTitle();
    void NewIcon();
    void NewAttentionIcon();
    void NewOverlayIcon();
    void NewToolTip();
    void NewStatus(const QString &status);
    void NewMenu();

private:
    StatusNotifier *m_owner;
};

StatusNotifier::StatusNotifier(QObject *parent)
    : QObject(parent), d(new Data)
{
    qDBusRegisterMetaType<SniPixmap>();
    qDBusRegisterMetaType<SniPixmaps>();
    qDBusRegisterMetaType<SniToolTip>();
    d->adaptor = new StatusNotifierAdaptor(this);
}

StatusNotifier::~StatusNotifier()
{
    if (d->shown) {
        QDBusConnection bus = QDBusConnection::sessionBus();
        bus.unregisterObject(ItemPath);
        bus.unregisterService(d->service);
    }
    delete d;
}

bool StatusNotifier::isAvailable()
{
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected() || !bus.interface() || !bus.interface()->isServiceRegistered(Watcher))
        return false;
    QDBusMessage call =
        QDBusMessage::createMethodCall(Watcher, WatcherPath, u"org.freedesktop.DBus.Properties"_s, u"Get"_s);
    call << Watcher << u"IsStatusNotifierHostRegistered"_s;
    const QDBusMessage reply = bus.call(call, QDBus::Block, 2000);
    return reply.type() == QDBusMessage::ReplyMessage && !reply.arguments().isEmpty()
        && qvariant_cast<QDBusVariant>(reply.arguments().constFirst()).variant().toBool();
}

void StatusNotifier::show()
{
    if (d->shown)
        return;
    d->shown = true;
    QDBusConnection bus = QDBusConnection::sessionBus();
    d->service = u"org.kde.StatusNotifierItem-%1-1"_s.arg(QCoreApplication::applicationPid());
    bus.registerService(d->service);
    bus.registerObject(ItemPath, this, QDBusConnection::ExportAdaptors);
    // the tray, started again (plasmashell restarted), forgets the items
    auto *watcher = new QDBusServiceWatcher(Watcher, bus, QDBusServiceWatcher::WatchForRegistration, this);
    connect(watcher, &QDBusServiceWatcher::serviceRegistered, this, &StatusNotifier::registerWithTray);
    registerWithTray();
}

void StatusNotifier::registerWithTray()
{
    QDBusMessage call = QDBusMessage::createMethodCall(Watcher, WatcherPath, Watcher, u"RegisterStatusNotifierItem"_s);
    call << d->service;
    QDBusConnection::sessionBus().asyncCall(call);
}

void StatusNotifier::setIcon(const QIcon &icon)
{
    SniPixmaps pixmaps;
    // each scale: the tray takes the one that fits its size
    const QSize size = icon.availableSizes().value(0, QSize(22, 22));
    for (const qreal scale : {1.0, 2.0, 3.0}) {
        const QImage image = icon.pixmap(size, scale).toImage().convertToFormat(QImage::Format_ARGB32);
        SniPixmap p{image.width(), image.height(), {}};
        p.bytes.resize(qsizetype(image.width()) * image.height() * 4);
        auto *to = reinterpret_cast<quint32 *>(p.bytes.data());
        for (int y = 0; y < image.height(); ++y) {
            const auto *line = reinterpret_cast<const quint32 *>(image.constScanLine(y));
            for (int x = 0; x < image.width(); ++x)
                *to++ = qToBigEndian(line[x]);
        }
        pixmaps.append(p);
    }
    d->icon = pixmaps;
    emit d->adaptor->NewIcon();
    emit d->adaptor->NewAttentionIcon();
}

void StatusNotifier::setToolTip(const QString &title, const QString &text)
{
    if (d->toolTip.title == title && d->toolTip.text == text)
        return;
    d->toolTip.title = title;
    d->toolTip.text = text;
    emit d->adaptor->NewToolTip();
}

void StatusNotifier::setNeedsAttention(bool needs)
{
    const QString status = needs ? u"NeedsAttention"_s : u"Active"_s;
    if (status == d->status)
        return;
    d->status = status;
    emit d->adaptor->NewStatus(status);
}

#include "StatusNotifier.moc"
