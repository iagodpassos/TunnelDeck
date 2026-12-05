#include "Activity.h"

#include "Describe.h"

void Activity::record(const AppState &state, qint64 now)
{
    for (const ConnectionRow &row : state.profiles + state.unmatched) {
        const QString key = Describe::key(row);
        const QString text = Describe::status(row);
        const auto last = m_last.constFind(key);
        // a connection first seen idle has nothing to tell yet
        if (last == m_last.constEnd() && Describe::tone(row) == Theme::Tone::Idle) {
            m_last.insert(key, text);
            continue;
        }
        if (last != m_last.constEnd() && *last == text)
            continue;
        // first seen under way: since when, if the service knows
        const qint64 at = last == m_last.constEnd() && row.since > 0 ? row.since : now;
        m_last.insert(key, text);
        QList<Event> &events = m_events[key];
        events.append({at, Describe::tone(row), text});
        if (events.size() > Kept)
            events.removeFirst();
    }
}
