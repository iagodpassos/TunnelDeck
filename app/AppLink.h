#pragma once

#include <QByteArray>
#include <QHash>
#include <QObject>
#include <QString>

class QJsonObject;
class QSocketNotifier;

// The app's own socket, where tunneldeckctl asks it to connect a profile
// that signs in through the app's browser, as its Connect button would, and
// hears how the sign-in goes (docs/ipc.md). Only the user's own processes
// get in: the socket is the user's alone and each peer's uid is checked.
// Plain POSIX sockets, so that the app needs no QtNetwork.
class AppLink : public QObject
{
    Q_OBJECT

public:
    explicit AppLink(QObject *parent = nullptr);
    ~AppLink() override;

    // where tunneldeckctl looks for it
    static QString defaultPath();
    // Replaces a socket left there by an app that stopped: the caller holds
    // the app's lock, so no other copy listens. False if it could not.
    bool listen(const QString &path);

public slots:
    // where the sign-in of `id` stands, told to whoever asked for it
    void stage(const QString &id, const QString &text, const QString &number, bool needsUser);
    // the sign-in of `id` is over: the service has the connection, or
    // `error` says why not; whoever asked for it hears it and is let go
    void finished(const QString &id, const QString &error);

signals:
    void connectRequested(const QString &id);

private:
    struct Peer
    {
        QSocketNotifier *notifier = nullptr;
        QByteArray in;
        // what it asked for, once it did
        QString id;
    };

    void accept();
    void read(int fd);
    void send(int fd, const QJsonObject &event);
    void drop(int fd);

    int m_fd = -1;
    QString m_path;
    QSocketNotifier *m_notifier = nullptr;
    QHash<int, Peer> m_peers;
};
