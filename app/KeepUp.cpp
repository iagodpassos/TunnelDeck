#include "KeepUp.h"

#include "Preferences.h"
#include "ServiceText.h"

#include <QJsonArray>
#include <QLocale>

#include <algorithm>

using namespace std::chrono_literals;
using namespace Qt::StringLiterals;

namespace {

constexpr int Day = 24 * 60;
// a network that just came back is given this long, in seconds
constexpr int SettleSeconds = 5;

std::optional<int> minutesOf(const QString &text)
{
    if (text.size() != 5)
        return std::nullopt;
    const QTime t = QTime::fromString(text, u"HH:mm"_s);
    if (!t.isValid())
        return std::nullopt;
    return t.hour() * 60 + t.minute();
}

QDateTime at(const QDate &day, int minutes)
{
    return QDateTime(day, QTime(minutes / 60, minutes % 60));
}

qint64 seconds(const QDateTime &t)
{
    return t.isValid() ? t.toSecsSinceEpoch() : 0;
}

} // namespace

// ---- the hours

std::optional<KeepUpHours> KeepUpHours::fromJson(const QJsonObject &keepUp)
{
    const auto from = minutesOf(keepUp["from"_L1].toString());
    const auto to = minutesOf(keepUp["to"_L1].toString());
    if (!from || !to)
        return std::nullopt;
    KeepUpHours h;
    h.from = *from;
    h.to = *to;
    for (const QJsonValue v : keepUp["days"_L1].toArray()) {
        const int d = v.toInt();
        if (d >= 1 && d <= 7 && !h.days.contains(d))
            h.days.append(d);
    }
    if (h.days.isEmpty())
        return std::nullopt;
    std::sort(h.days.begin(), h.days.end());
    h.connectAtStart = keepUp["connect_at_start"_L1].toBool();
    return h;
}

QJsonObject KeepUpHours::toJson() const
{
    QJsonArray d;
    for (const int day : days)
        d.append(day);
    QJsonObject o{{"from"_L1, stored(from)}, {"to"_L1, stored(to)}, {"days"_L1, d}};
    if (connectAtStart)
        o.insert("connect_at_start"_L1, true);
    return o;
}

QDateTime KeepUpHours::began(const QDateTime &t) const
{
    const QDate day = t.date();
    const int m = t.time().hour() * 60 + t.time().minute();
    if (from < to) {
        if (m >= from && m < to && days.contains(day.dayOfWeek()))
            return at(day, from);
        return {};
    }
    // past midnight, or the whole day when they meet
    if (m >= from && days.contains(day.dayOfWeek()))
        return at(day, from);
    const QDate before = day.addDays(-1);
    if (m < to && days.contains(before.dayOfWeek()))
        return at(before, from);
    return {};
}

int KeepUpHours::length() const
{
    const int l = (to - from + Day) % Day;
    return l == 0 ? Day : l;
}

QString KeepUpHours::text(int minutes)
{
    return QLocale().toString(QTime(minutes / 60, minutes % 60), QLocale::ShortFormat);
}

QString KeepUpHours::stored(int minutes)
{
    return QTime(minutes / 60, minutes % 60).toString(u"HH:mm"_s);
}

// ---- keeping them up

KeepUp::KeepUp(QObject *parent)
    : QObject(parent)
    , m_onlineSince(QDateTime::fromSecsSinceEpoch(0))
{
    m_timer.setInterval(1s);
    connect(&m_timer, &QTimer::timeout, this, &KeepUp::tick);
}

void KeepUp::setClock(std::function<QDateTime()> now)
{
    m_now = std::move(now);
    m_timer.stop();
}

QDateTime KeepUp::now() const
{
    return m_now ? m_now() : QDateTime::currentDateTime();
}

void KeepUp::setHours(const QHash<QString, KeepUpHours> &hours)
{
    m_hours = hours;
    for (auto it = m_tracks.begin(); it != m_tracks.end();) {
        if (m_hours.contains(it.key())) {
            ++it;
        } else {
            unpause(it.key(), *it);
            it = m_tracks.erase(it);
        }
    }
    if (!m_now) {
        if (m_hours.isEmpty())
            m_timer.stop();
        else if (!m_timer.isActive())
            m_timer.start();
    }
    if (!m_state)
        return;
    QStringList out;
    run(out);
    publish(true);
    request(out);
}

QSet<QString> KeepUp::ids() const
{
    return {m_hours.keyBegin(), m_hours.keyEnd()};
}

void KeepUp::setState(const AppState &state)
{
    m_state = state;
    QStringList out;
    run(out);
    publish(true);
    request(out);
}

void KeepUp::tick()
{
    if (!m_state)
        return;
    QStringList out;
    run(out);
    publish(false);
    request(out);
}

void KeepUp::setOnline(bool online)
{
    if (online == m_online)
        return;
    m_online = online;
    if (online)
        m_onlineSince = now();
    publish(false);
}

void KeepUp::userDisconnected(const QString &id)
{
    if (!m_hours.contains(id))
        return;
    Track &t = track(id);
    const QDateTime n = now();
    // until it is seen down: the state may still say it is up
    t.wasUp = false;
    t.leaving = true;
    if (m_hours.value(id).contains(n))
        pause(id, t, n);
    else
        reset(t);
    publish(true);
}

void KeepUp::userConnected(const QString &id)
{
    if (!m_hours.contains(id))
        return;
    Track &t = track(id);
    unpause(id, t);
    reset(t);
    t.leaving = false;
    publish(true);
}

void KeepUp::stop(const QString &id)
{
    if (!m_hours.contains(id))
        return;
    Track &t = track(id);
    const QDateTime n = now();
    if (m_hours.value(id).contains(n))
        pause(id, t, n);
    else
        reset(t);
    publish(true);
}

void KeepUp::attemptFailed(const QString &id, const QString &why)
{
    if (!m_hours.contains(id))
        return;
    Track &t = track(id);
    if (!t.trying)
        return;
    failed(t, ServiceText::translate(why), false, now());
    publish(true);
}

KeepUp::Track &KeepUp::track(const QString &id)
{
    auto it = m_tracks.find(id);
    if (it == m_tracks.end()) {
        it = m_tracks.insert(id, Track{});
        it->pausedAt = Preferences::keepUpPaused(id);
    }
    return *it;
}

void KeepUp::run(QStringList &out)
{
    // a service that does not answer says nothing of the connections: one
    // being updated keeps them
    if (!m_state || m_state->service.kind != ServiceState::Kind::Running)
        return;
    const QDateTime n = now();
    for (auto it = m_hours.cbegin(); it != m_hours.cend(); ++it) {
        if (const ConnectionRow *row = m_state->find(it.key()))
            look(it.key(), track(it.key()), *row, n, out);
    }
}

void KeepUp::look(const QString &id, Track &t, const ConnectionRow &row, const QDateTime &now, QStringList &out)
{
    const KeepUpHours hours = m_hours.value(id);
    const bool inside = hours.contains(now);
    // up and not on its way down: a disconnection asked for shows as up
    // until the service has it
    const bool up = row.connected() && !row.pending;
    const bool failure = row.managed && row.failed() && !row.pending;
    const bool idle = !row.managed && !row.pending && !row.external;
    const bool first = !t.known;
    const bool fresh = failure && row.since != t.failureSince;
    const bool entering = inside && (first || !t.inside);
    t.known = true;
    if (failure)
        t.failureSince = row.since;

    if (!inside) {
        // the hours are over: what they kept goes with them
        if (t.inside) {
            reset(t);
            unpause(id, t);
        }
        t.inside = false;
        t.leaving = false;
        t.wasUp = up;
        return;
    }
    t.inside = true;
    // disconnected by the user: not up again until it was seen down, which
    // the state may take a moment to say
    if (t.leaving) {
        if (row.connected())
            return;
        t.leaving = false;
    }

    if (up) {
        if (!t.wasUp) {
            t.wasUp = true;
            t.upSince = row.since > 0 ? QDateTime::fromSecsSinceEpoch(row.since) : now;
            t.trying = false;
            t.next = {};
            t.gaveUp = false;
            t.refused = false;
            // connected again, by whoever: the pause is over
            unpause(id, t);
        }
        // up long enough: a drop counts its attempts from the start
        if (t.attempts > 0 && t.upSince.secsTo(now) >= SteadySeconds)
            reset(t);
        return;
    }

    if (fresh && !first) {
        if (t.wasUp) {
            // it dropped
            t.wasUp = false;
            t.droppedAt = now;
            if (!paused(id, t, now))
                failed(t, row.detail, row.refused, now);
        } else if (t.trying) {
            failed(t, row.detail, row.refused, now);
        }
    } else if (idle && t.wasUp) {
        // disconnected by something other than the app: the command line
        t.wasUp = false;
        pause(id, t, now);
    } else if (first) {
        t.wasUp = false;
    }

    if (t.trying && t.tryingSince.secsTo(now) >= AttemptSeconds)
        failed(t, tr("it did not connect within %n minute(s)", nullptr, AttemptSeconds / 60), false, now);

    if (paused(id, t, now) || t.gaveUp || t.trying)
        return;
    if (entering && hours.connectAtStart && row.connectable() && !t.next.isValid()) {
        // its hours begin
        reset(t);
        t.next = now;
    }
    if (!t.next.isValid() || now < t.next)
        return;
    // no attempt, nor one counted, without a network
    if (!m_online || m_onlineSince.secsTo(now) < SettleSeconds)
        return;
    t.next = {};
    ++t.attempts;
    t.trying = true;
    t.tryingSince = now;
    t.lastTry = now;
    // otherwise on its way already, which is taken as the attempt
    if (row.connectable())
        out.append(id);
}

void KeepUp::failed(Track &t, const QString &why, bool refused, const QDateTime &now)
{
    t.trying = false;
    t.why = why;
    t.refused = refused;
    // credentials refused are refused again, and some gateways lock the
    // account or the address after a few
    if (refused || t.attempts >= Attempts) {
        t.gaveUp = true;
        t.next = {};
        return;
    }
    t.next = now.addSecs(Delays[size_t(t.attempts)]);
}

bool KeepUp::paused(const QString &id, const Track &t, const QDateTime &now) const
{
    if (!t.pausedAt.isValid())
        return false;
    const QDateTime began = m_hours.value(id).began(now);
    return began.isValid() && t.pausedAt >= began;
}

void KeepUp::pause(const QString &id, Track &t, const QDateTime &now)
{
    reset(t);
    t.pausedAt = now;
    Preferences::setKeepUpPaused(id, now);
}

void KeepUp::unpause(const QString &id, Track &t)
{
    if (!t.pausedAt.isValid())
        return;
    t.pausedAt = {};
    Preferences::setKeepUpPaused(id, {});
}

void KeepUp::reset(Track &t)
{
    t.attempts = 0;
    t.next = {};
    t.trying = false;
    t.gaveUp = false;
    t.refused = false;
    t.why.clear();
    t.droppedAt = {};
    t.lastTry = {};
}

KeepUpInfo KeepUp::info(const QString &id, const Track &t, const QDateTime &now) const
{
    const KeepUpHours hours = m_hours.value(id);
    KeepUpInfo k;
    k.has = true;
    k.from = KeepUpHours::text(hours.from);
    k.to = KeepUpHours::text(hours.to);
    QStringList days;
    for (const int d : hours.days)
        days.append(QLocale().dayName(d, QLocale::ShortFormat));
    k.days = days.join(u", "_s);
    k.attempt = t.attempts;
    k.attempts = Attempts;
    k.next = seconds(t.next);
    k.droppedAt = seconds(t.droppedAt);
    k.lastTry = seconds(t.lastTry);
    k.refused = t.refused;
    k.why = t.why;
    k.offline = !m_online;
    if (!t.known || !hours.contains(now))
        k.phase = KeepUpInfo::Phase::Off;
    else if (paused(id, t, now))
        k.phase = KeepUpInfo::Phase::Paused;
    else if (t.gaveUp)
        k.phase = KeepUpInfo::Phase::GaveUp;
    else if (t.trying)
        k.phase = KeepUpInfo::Phase::Trying;
    else if (t.next.isValid())
        k.phase = KeepUpInfo::Phase::Waiting;
    else
        k.phase = KeepUpInfo::Phase::Watching;
    return k;
}

void KeepUp::publish(bool always)
{
    if (!m_state)
        return;
    const QDateTime n = now();
    AppState marked = *m_state;
    QString shown;
    for (ConnectionRow &row : marked.profiles) {
        if (!m_hours.contains(row.id))
            continue;
        row.keepUp = info(row.id, m_tracks.value(row.id), n);
        const KeepUpInfo &k = row.keepUp;
        shown += u"%1 %2 %3 %4 %5 %6 %7\n"_s.arg(row.id)
                     .arg(int(k.phase))
                     .arg(k.attempt)
                     .arg(k.next)
                     .arg(int(k.offline))
                     .arg(k.from + k.to + k.days, k.why);
    }
    if (!always && shown == m_shown)
        return;
    m_shown = shown;
    m_marked = marked;
    emit stateChanged(marked);
}

void KeepUp::request(const QStringList &ids)
{
    // after the state went out: connecting sends a new one right away
    for (const QString &id : ids)
        emit connectRequested(id);
}
