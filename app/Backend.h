#pragma once

#include "AppState.h"

#include <QDeadlineTimer>
#include <QHash>
#include <QObject>
#include <QSet>
#include <QThreadPool>
#include <QTimer>

#include <functional>
#include <memory>
#include <optional>

// Reads the state with the Rust library, off the main thread, and connects
// and disconnects through it.
class Backend : public QObject
{
    Q_OBJECT

public:
    explicit Backend(QObject *parent = nullptr);
    ~Backend() override;

    // Reads the state now, from then on periodically, and as soon as the
    // service says its connections changed.
    void start();

public slots:
    void refresh();
    // The service was just installed: it is read again and again until it
    // answers, for a while, not every 10 seconds.
    void expectService();
    // 1Password may ask for approval first: the connection shows as pending
    // meanwhile. A Cisco profile signs in first, through signInNeeded().
    void connectProfile(const QString &id);
    void disconnectProfile(const QString &id);
    void answer(const QString &id, const QString &code);
    // where a sign-in stands, for its connection's row: a number to type on
    // the phone, whether it waits for the user
    void signInStage(const QString &id, const QString &text, const QString &number = {}, bool needsUser = false);
    // an empty error: the service took the connection, or the user gave up
    void signInFinished(const QString &id, const QString &error);
    // Connects it for KeepUp: a failure is said by connectFailed only.
    void connectQuietly(const QString &id);
    // The profiles kept up in their hours: KeepUp signs them in again, not
    // signInAgain().
    void setKeptUp(const QSet<QString> &ids);

signals:
    void stateChanged(const AppState &state);
    void failed();
    // `name` is the connection's, for people
    void actionFailed(const QString &name, const QString &error);
    // a Cisco profile connects through a sign-in in the app's browser,
    // which reports to signInStage() and signInFinished()
    void signInNeeded(const QString &id);
    // connecting it failed before the service had it, or the service
    // refused to; `error` for people
    void connectFailed(const QString &id, const QString &error);
    // a connection the app was asked for is the service's now, or `error`
    // says why not; empty without a connection: the user gave up its
    // sign-in
    void connectEnded(const QString &id, const QString &error);
    // its secrets are in the passwords file, which needs its master
    // password first (or to be made: `missing`)
    void vaultNeeded(const QString &id, bool missing);

private:
    void finish(const QByteArray &json);
    void act(const QString &id, bool connecting);
    void signIn(const QString &id);
    // signs in again, once, to a session that expired while it was watched
    void signInAgain();
    QString name(const QString &id) const;
    // runs `call` off the main thread, then reports how it went
    void run(const QString &id, std::function<char *()> call, bool connecting = false);
    void actionDone(const QString &id, const QByteArray &json, bool connecting);
    void connectionFailed(const QString &id, const QString &error);
    // the last state read, with what is pending
    void publish();
    // how often to read the state; `busy`: a connection is on its way
    void pace(bool busy);
    // the service says when its connections change, also those started
    // elsewhere (tunneldeckctl) or that dropped: the state is read then
    void watch();

    struct Watcher;

    QThreadPool m_pool;
    QTimer m_timer;
    bool m_busy = false;
    // something changed while the state was being read: read it again
    bool m_stale = false;
    std::shared_ptr<Watcher> m_watcher;
    // the service coming up, after it was installed
    QDeadlineTimer m_expecting;
    std::optional<AppState> m_last;
    // what is under way for each connection on its way to the service
    QHash<QString, Pending> m_pending;
    // each Cisco connection's state when last read, to see it expire
    QHash<QString, QString> m_sessions;
    // signed in again after they expired, until they connect
    QSet<QString> m_signedInAgain;
    QSet<QString> m_keptUp;
    // connecting for KeepUp: no message for a failure
    QSet<QString> m_quiet;
    // asked to connect before the state was first read
    QSet<QString> m_early;
};
