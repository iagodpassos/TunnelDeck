#pragma once

#include "AppState.h"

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
    // meanwhile.
    void connectProfile(const QString &id);
    void disconnectProfile(const QString &id);
    void answer(const QString &id, const QString &code);

signals:
    void stateChanged(const AppState &state);
    void failed();
    // `name` is the connection's, for people
    void actionFailed(const QString &name, const QString &error);

private:
    void finish(const QByteArray &json);
    void act(const QString &id, bool connecting);
    // runs `call` off the main thread, then reports how it went
    void run(const QString &id, std::function<char *()> call);
    void actionDone(const QString &id, const QByteArray &json);
    // the last state read, with what is pending
    void publish();

    QThreadPool m_pool;
    QTimer m_timer;
    bool m_busy = false;
    std::optional<AppState> m_last;
    QSet<QString> m_pending;
};
