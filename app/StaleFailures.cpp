#include "StaleFailures.h"

#include <chrono>

using namespace std::chrono_literals;

StaleFailures::StaleFailures(QObject *parent)
    : QObject(parent)
{
    m_timer.setInterval(1min);
    connect(&m_timer, &QTimer::timeout, this, &StaleFailures::tick);
    m_timer.start();
}

void StaleFailures::setClock(std::function<QDateTime()> now)
{
    m_now = std::move(now);
    m_timer.stop();
}

QDateTime StaleFailures::now() const
{
    return m_now ? m_now() : QDateTime::currentDateTime();
}

void StaleFailures::setState(const AppState &state)
{
    m_state = state;
    tick();
}

void StaleFailures::tick()
{
    // a service that does not answer says nothing of the connections
    if (!m_state || m_state->service.kind != ServiceState::Kind::Running)
        return;
    const qint64 n = now().toSecsSinceEpoch();
    QHash<QString, qint64> asked;
    QStringList stale;
    for (const ConnectionRow &row : std::as_const(m_state->profiles)) {
        // a failure the service keeps for it; anything else is forgotten
        if (row.id.isEmpty() || !row.managed || !row.failed())
            continue;
        // asked once: its dismissal may be on its way
        if (const auto it = m_asked.constFind(row.id); it != m_asked.cend() && *it == row.since) {
            asked.insert(row.id, row.since);
            continue;
        }
        // something under way, or more attempts to come in its hours
        if (row.pending || row.keepUp.retrying() || row.since <= 0 || n - row.since < KeepSeconds)
            continue;
        asked.insert(row.id, row.since);
        stale.append(row.id);
    }
    m_asked = std::move(asked);
    // once done with the state: a slot may well bring another
    for (const QString &id : std::as_const(stale))
        emit dismissRequested(id);
}
