#pragma once

#include "AppState.h"

#include <QHash>
#include <QObject>
#include <QSet>
#include <QThreadPool>
#include <QTimer>

#include <functional>
#include <optional>

// Reads the state with the Rust library, off the main thread, and connects
// and disconnects through it.
class Backend : public QObject
{
    Q_OBJECT

public:
    explicit Backend(QObject *parent = nullptr);
    ~Backend() override;

    // Reads the state now and from then on periodically.
    void start();

public slots:
    void refresh();
    // 1Password may ask for approval first: the connection shows as pending
    // meanwhile. A Cisco profile signs in first, through signInNeeded().
    void connectProfile(const QString &id);
    void disconnectProfile(const QString &id);
    void answer(const QString &id, const QString &code);
    // where a sign-in stands, for its connection's row
    void signInStage(const QString &id, const QString &text);
    // an empty error: the service took the connection, or the user gave up
    void signInFinished(const QString &id, const QString &error);

signals:
    void stateChanged(const AppState &state);
    void failed();
    // `name` is the connection's, for people
    void actionFailed(const QString &name, const QString &error);
    // a Cisco profile connects through a sign-in in the app's browser,
    // which reports to signInStage() and signInFinished()
    void signInNeeded(const QString &id);

private:
    void finish(const QByteArray &json);
    void act(const QString &id, bool connecting);
    void signIn(const QString &id);
    // signs in again, once, to a session that expired while it was watched
    void signInAgain();
    QString name(const QString &id) const;
    // runs `call` off the main thread, then reports how it went
    void run(const QString &id, std::function<char *()> call);
    void actionDone(const QString &id, const QByteArray &json);
    // the last state read, with what is pending
    void publish();

    QThreadPool m_pool;
    QTimer m_timer;
    bool m_busy = false;
    std::optional<AppState> m_last;
    // what is under way for each connection on its way to the service
    QHash<QString, QString> m_pending;
    // each Cisco connection's state when last read, to see it expire
    QHash<QString, QString> m_sessions;
    // signed in again after they expired, until they connect
    QSet<QString> m_signedInAgain;
};
