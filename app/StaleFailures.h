#pragma once

#include "AppState.h"

#include <QDateTime>
#include <QHash>
#include <QObject>
#include <QTimer>

#include <functional>
#include <optional>

// Lets go of failures nobody came back to: a connection that failed, and
// that nothing is going to try again, is dismissed some hours after it did,
// as its Dismiss button would. It only works while the app runs; opened
// later, the app lets go at once of those that waited long enough.
class StaleFailures : public QObject
{
    Q_OBJECT

public:
    static constexpr int KeepSeconds = 12 * 60 * 60;

    explicit StaleFailures(QObject *parent = nullptr);

    // For the tests: what the time is, and no timer of its own.
    void setClock(std::function<QDateTime()> now);

public slots:
    // the state as KeepUp marks it: what it still tries is not over
    void setState(const AppState &state);
    // Runs every minute on its own; the tests call it.
    void tick();

signals:
    void dismissRequested(const QString &profileId);

private:
    QDateTime now() const;

    std::function<QDateTime()> m_now;
    QTimer m_timer;
    std::optional<AppState> m_state;
    // the failures asked to go, by connection: when each happened
    QHash<QString, qint64> m_asked;
};
