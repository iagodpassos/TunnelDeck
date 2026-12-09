#include "AppLink.h"

#include "tunneldeck.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSocketNotifier>
#include <QtLogging>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

using namespace Qt::StringLiterals;

namespace {

// a request is a short line; more is not tunneldeckctl
constexpr qsizetype MaxRequest = 4096;
constexpr int MaxPeers = 16;
constexpr qsizetype MaxProfileId = 200;

void closeOnExec(int fd, bool nonBlocking)
{
    ::fcntl(fd, F_SETFD, ::fcntl(fd, F_GETFD) | FD_CLOEXEC);
    if (nonBlocking)
        ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
}

bool sameUser(int fd)
{
#ifdef Q_OS_MACOS
    uid_t uid = 0;
    gid_t gid = 0;
    if (::getpeereid(fd, &uid, &gid) != 0)
        return false;
#else
    ucred cred{};
    socklen_t length = sizeof cred;
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &length) != 0 || length != sizeof cred)
        return false;
    const uid_t uid = cred.uid;
#endif
    return uid == ::getuid();
}

} // namespace

AppLink::AppLink(QObject *parent)
    : QObject(parent)
{
}

AppLink::~AppLink()
{
    for (auto it = m_peers.cbegin(); it != m_peers.cend(); ++it)
        ::close(it.key());
    if (m_fd >= 0) {
        ::close(m_fd);
        ::unlink(QFile::encodeName(m_path).constData());
    }
}

QString AppLink::defaultPath()
{
    char *raw = td_app_link_path();
    const QString path = raw ? QFile::decodeName(raw) : QString();
    td_string_free(raw);
    return path;
}

bool AppLink::listen(const QString &path)
{
    const QByteArray name = QFile::encodeName(path);
    sockaddr_un address{};
    if (path.isEmpty() || name.size() >= qsizetype(sizeof address.sun_path)) {
        qWarning("TunnelDeck: no socket for tunneldeckctl: the path is too long: %s", name.constData());
        return false;
    }
    QDir().mkpath(QFileInfo(path).absolutePath());
    // one left by an app that stopped: never anything else
    struct stat info{};
    if (::lstat(name.constData(), &info) == 0) {
        if (!S_ISSOCK(info.st_mode)) {
            qWarning("TunnelDeck: no socket for tunneldeckctl: something else is at %s", name.constData());
            return false;
        }
        ::unlink(name.constData());
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return false;
    closeOnExec(fd, true);
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, name.constData(), name.size());
    if (::bind(fd, reinterpret_cast<const sockaddr *>(&address), sizeof address) != 0
        || ::chmod(name.constData(), 0600) != 0 || ::listen(fd, 8) != 0) {
        qWarning("TunnelDeck: no socket for tunneldeckctl at %s: %s", name.constData(), std::strerror(errno));
        ::close(fd);
        ::unlink(name.constData());
        return false;
    }
    m_fd = fd;
    m_path = path;
    m_notifier = new QSocketNotifier(fd, QSocketNotifier::Read, this);
    connect(m_notifier, &QSocketNotifier::activated, this, &AppLink::accept);
    return true;
}

void AppLink::accept()
{
    for (;;) {
        const int fd = ::accept(m_fd, nullptr, nullptr);
        if (fd < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        closeOnExec(fd, true);
        if (!sameUser(fd) || m_peers.size() >= MaxPeers) {
            ::close(fd);
            continue;
        }
#ifdef SO_NOSIGPIPE
        // a peer gone while it is told something must not end the app
        const int on = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
        Peer peer;
        peer.notifier = new QSocketNotifier(fd, QSocketNotifier::Read, this);
        connect(peer.notifier, &QSocketNotifier::activated, this, [this, fd] { read(fd); });
        m_peers.insert(fd, peer);
    }
}

void AppLink::read(int fd)
{
    auto it = m_peers.find(fd);
    if (it == m_peers.end())
        return;
    char buffer[1024];
    const ssize_t n = ::read(fd, buffer, sizeof buffer);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    if (n <= 0) {
        drop(fd);
        return;
    }
    // one request per connection: what follows it is not listened to
    if (!it->id.isEmpty())
        return;
    it->in.append(buffer, n);
    const qsizetype end = it->in.indexOf('\n');
    if (end < 0) {
        if (it->in.size() > MaxRequest)
            drop(fd);
        return;
    }
    const QJsonObject request = QJsonDocument::fromJson(it->in.left(end)).object();
    const QString id = request["profile"_L1].toString();
    const bool valid = request["request"_L1].toString() == u"connect" && !id.isEmpty() && id.size() <= MaxProfileId
                       && std::none_of(id.cbegin(), id.cend(), [](QChar c) { return c.category() == QChar::Other_Control; });
    if (!valid) {
        send(fd, {{u"event"_s, u"done"_s}, {u"error"_s, u"not a request the app knows"_s}});
        drop(fd);
        return;
    }
    it->id = id;
    it->in.clear();
    // what it sets off may be over before this returns, the peer let go
    emit connectRequested(id);
}

void AppLink::stage(const QString &id, const QString &text, const QString &number, bool needsUser)
{
    const QJsonObject event{{u"event"_s, u"stage"_s}, {u"text"_s, text}, {u"number"_s, number}, {u"needs_user"_s, needsUser}};
    for (const int fd : m_peers.keys()) {
        if (m_peers.value(fd).id == id)
            send(fd, event);
    }
}

void AppLink::finished(const QString &id, const QString &error)
{
    const QJsonObject event{{u"event"_s, u"done"_s}, {u"error"_s, error}};
    for (const int fd : m_peers.keys()) {
        if (m_peers.value(fd).id == id) {
            send(fd, event);
            drop(fd);
        }
    }
}

void AppLink::send(int fd, const QJsonObject &event)
{
    if (!m_peers.contains(fd))
        return;
    const QByteArray line = QJsonDocument(event).toJson(QJsonDocument::Compact) + '\n';
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL;
#else
    const int flags = 0;
#endif
    // short lines to a peer that reads them: one that does not is let go
    if (::send(fd, line.constData(), size_t(line.size()), flags) != ssize_t(line.size()))
        drop(fd);
}

void AppLink::drop(int fd)
{
    const auto it = m_peers.find(fd);
    if (it == m_peers.end())
        return;
    // it may be the one whose signal runs now
    it->notifier->setEnabled(false);
    it->notifier->deleteLater();
    m_peers.erase(it);
    ::close(fd);
}
