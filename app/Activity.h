#pragma once

#include "AppState.h"
#include "ui/Theme.h"

#include <QHash>
#include <QList>
#include <QString>

// What happened to each connection while the app watched: every time it
// said something new about where it stands.
class Activity
{
public:
    struct Event
    {
        qint64 at = 0; // seconds since the epoch
        Theme::Tone tone = Theme::Tone::Idle;
        QString text;
    };

    // the most kept for a connection
    static constexpr int Kept = 40;

    // `now` in seconds since the epoch
    void record(const AppState &state, qint64 now);
    // oldest first; `key` as Describe::key()
    QList<Event> of(const QString &key) const { return m_events.value(key); }

private:
    QHash<QString, QList<Event>> m_events;
    // what each one said last
    QHash<QString, QString> m_last;
};
