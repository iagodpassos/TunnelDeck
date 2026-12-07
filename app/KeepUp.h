#pragma once

#include "AppState.h"

#include <QDateTime>
#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QSet>
#include <QTimer>

#include <array>
#include <functional>
#include <optional>

// A connection's hours, from its profile's "keep_up".
struct KeepUpHours
{
    // minutes since midnight; `to` before `from` goes past midnight, and
    // the same for both is the whole day
    int from = 0;
    int to = 0;
    // the days they begin on: 1 is Monday, 7 Sunday
    QList<int> days;
    bool connectAtStart = false;

    static std::optional<KeepUpHours> fromJson(const QJsonObject &keepUp);
    QJsonObject toJson() const;
    // When the stretch `t` is in began, in local time; invalid outside them.
    QDateTime began(const QDateTime &t) const;
    bool contains(const QDateTime &t) const { return began(t).isValid(); }
    // how long a stretch lasts, in minutes
    int length() const;
    // "08:00", in the user's format
    static QString text(int minutes);
    // "HH:MM", as profiles.json has it
    static QString stored(int minutes);
};

// Keeps connections up in their hours: one that drops is connected again,
// a few times, a while apart; one refused is left alone, as is one the user
// disconnected, until the hours end. At their start it may connect them too.
//
// It sees the state on its way to the windows and marks each row with
// what it is doing (ConnectionRow::keepUp). It only works while the app
// runs: the sign-in of a Cisco profile and 1Password need it.
class KeepUp : public QObject
{
    Q_OBJECT

public:
    static constexpr int Attempts = 3;
    // before each attempt, after a drop or the attempt before failed
    static constexpr std::array<int, Attempts> Delays = {5, 60, 300};
    // up this long, a drop counts its attempts from the start again
    static constexpr int SteadySeconds = 15 * 60;
    // an attempt that has not connected nor failed by then failed (a
    // sign-in gives up after 5 minutes)
    static constexpr int AttemptSeconds = 7 * 60;

    explicit KeepUp(QObject *parent = nullptr);

    // For the tests: what the time is, and no timer of its own.
    void setClock(std::function<QDateTime()> now);

    // From the profiles: those with hours.
    void setHours(const QHash<QString, KeepUpHours> &hours);
    QSet<QString> ids() const;

    // the last state, marked
    const AppState *state() const { return m_marked ? &*m_marked : nullptr; }

public slots:
    void setState(const AppState &state);
    // Without a network no attempt is made, nor counted.
    void setOnline(bool online);
    // The user disconnected it, or gave its sign-in up: left alone until
    // its hours end.
    void userDisconnected(const QString &id);
    // The user connected it: its attempts count from the start again.
    void userConnected(const QString &id);
    // No more attempts for this drop, the one under way aside.
    void stop(const QString &id);
    // An attempt failed before the service had it: 1Password, the sign-in.
    void attemptFailed(const QString &id, const QString &why);
    // Runs every second on its own; the tests call it.
    void tick();

signals:
    // marked
    void stateChanged(const AppState &state);
    void connectRequested(const QString &id);

private:
    struct Track
    {
        // seen in a state
        bool known = false;
        bool wasUp = false;
        // inside the hours at the last look
        bool inside = false;
        // the time of the failure last seen, to tell a new one
        qint64 failureSince = -1;
        int attempts = 0;
        QDateTime next;
        bool trying = false;
        QDateTime tryingSince;
        QDateTime upSince;
        QDateTime droppedAt;
        QDateTime lastTry;
        bool gaveUp = false;
        bool refused = false;
        QString why;
        QDateTime pausedAt;
        // the user disconnected it, and the state still says it is up
        bool leaving = false;
    };

    QDateTime now() const;
    Track &track(const QString &id);
    // goes over each connection with hours; those to connect go in `out`
    void run(QStringList &out);
    void look(const QString &id, Track &t, const ConnectionRow &row, const QDateTime &now, QStringList &out);
    void failed(Track &t, const QString &why, bool refused, const QDateTime &now);
    bool paused(const QString &id, const Track &t, const QDateTime &now) const;
    void pause(const QString &id, Track &t, const QDateTime &now);
    void unpause(const QString &id, Track &t);
    // a fresh start for its attempts
    static void reset(Track &t);
    KeepUpInfo info(const QString &id, const Track &t, const QDateTime &now) const;
    // marks the state and sends it on, if anything changed or `always`
    void publish(bool always);
    void request(const QStringList &ids);

    std::function<QDateTime()> m_now;
    QTimer m_timer;
    QHash<QString, KeepUpHours> m_hours;
    QHash<QString, Track> m_tracks;
    std::optional<AppState> m_state;
    std::optional<AppState> m_marked;
    QString m_shown;
    bool m_online = true;
    // a network that just came back is given a moment
    QDateTime m_onlineSince;
};
