#include "AppState.h"
#include "Describe.h"
#include "KeepUp.h"
#include "Notices.h"
#include "Preferences.h"
#include "StaleFailures.h"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTest>

using namespace Qt::StringLiterals;
using Phase = KeepUpInfo::Phase;

namespace {

// Monday, 7 December 2026
QDateTime monday(int hour, int minute = 0, int second = 0)
{
    return QDateTime(QDate(2026, 12, 7), QTime(hour, minute, second));
}

KeepUpHours hours(const QString &from, const QString &to, QList<int> days = {1, 2, 3, 4, 5}, bool atStart = false)
{
    QJsonArray d;
    for (const int day : days)
        d.append(day);
    QJsonObject o{{u"from"_s, from}, {u"to"_s, to}, {u"days"_s, d}};
    if (atStart)
        o.insert(u"connect_at_start"_s, true);
    const auto h = KeepUpHours::fromJson(o);
    Q_ASSERT(h);
    return *h;
}

} // namespace

// The logic of keeping a connection up in its hours, on a clock of the
// test's own.
class TestKeepUp : public QObject
{
    Q_OBJECT

    QDateTime m_now;
    KeepUp *m_keep = nullptr;
    QSignalSpy *m_asked = nullptr;
    qint64 m_since = 0;

    // one OpenVPN profile, "acme"
    AppState state(const QString &session, bool pending = false, bool refused = false,
                   ServiceState::Kind service = ServiceState::Kind::Running)
    {
        AppState s;
        s.service.kind = service;
        ConnectionRow r;
        r.id = u"acme"_s;
        r.name = u"Acme"_s;
        r.kind = u"openvpn"_s;
        r.managed = !session.isEmpty();
        r.session = session;
        r.pending = pending;
        r.refused = refused;
        r.since = m_since;
        if (session == u"failed")
            r.detail = refused ? u"the server refused the username or password"_s : u"openvpn stopped"_s;
        s.profiles.append(r);
        return s;
    }

    void at(const QDateTime &t)
    {
        m_now = t;
        m_keep->tick();
    }

    // a new state from the service, at a new time
    void see(const QString &session, bool pending = false, bool refused = false)
    {
        // when it changed: now, and never twice the same
        m_since = qMax(m_since + 1, m_now.toSecsSinceEpoch());
        m_keep->setState(state(session, pending, refused));
    }

    // the state unchanged, as the next read brings it
    void again(const QString &session, bool pending = false)
    {
        m_keep->setState(state(session, pending));
    }

    KeepUpInfo info() const
    {
        const AppState *s = m_keep->state();
        return s && !s->profiles.isEmpty() ? s->profiles[0].keepUp : KeepUpInfo{};
    }

    int asked() const { return int(m_asked->size()); }

    void start(const KeepUpHours &h, const QString &session = u"connected"_s)
    {
        m_since = m_now.toSecsSinceEpoch();
        m_keep->setHours({{u"acme"_s, h}});
        m_keep->setState(state(session));
    }

private slots:
    void initTestCase()
    {
        QStandardPaths::setTestModeEnabled(true);
        QDir().mkpath(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation));
    }

    void init()
    {
        QFile::remove(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + u"/preferences.ini"_s);
        m_now = monday(10);
        m_since = 0;
        m_keep = new KeepUp;
        m_keep->setClock([this] { return m_now; });
        m_asked = new QSignalSpy(m_keep, &KeepUp::connectRequested);
    }

    void cleanup()
    {
        delete m_asked;
        delete m_keep;
    }

    void readsTheHours()
    {
        const KeepUpHours day = hours(u"08:00"_s, u"18:00"_s);
        QVERIFY(day.contains(monday(8)));
        QVERIFY(day.contains(monday(17, 59)));
        QVERIFY(!day.contains(monday(18)));
        QVERIFY(!day.contains(monday(7, 59)));
        QCOMPARE(day.began(monday(12)), monday(8));
        QCOMPARE(day.length(), 600);
        // not on Saturday
        QVERIFY(!day.contains(QDateTime(QDate(2026, 12, 12), QTime(10, 0))));

        // past midnight: the night that begins on Friday, and not Sunday's
        const KeepUpHours night = hours(u"22:00"_s, u"06:00"_s, {5});
        QVERIFY(night.contains(QDateTime(QDate(2026, 12, 11), QTime(23, 0))));
        QVERIFY(night.contains(QDateTime(QDate(2026, 12, 12), QTime(5, 59))));
        QCOMPARE(night.began(QDateTime(QDate(2026, 12, 12), QTime(3, 0))), QDateTime(QDate(2026, 12, 11), QTime(22, 0)));
        QVERIFY(!night.contains(QDateTime(QDate(2026, 12, 12), QTime(6, 0))));
        QVERIFY(!night.contains(QDateTime(QDate(2026, 12, 13), QTime(23, 0))));

        // the same time for both: the whole day
        const KeepUpHours whole = hours(u"00:00"_s, u"00:00"_s, {1});
        QCOMPARE(whole.length(), 24 * 60);
        QVERIFY(whole.contains(monday(0)) && whole.contains(monday(23, 59)));
        QVERIFY(!whole.contains(monday(0).addDays(1)));

        // as profiles.json has them
        const KeepUpHours start = hours(u"08:30"_s, u"18:00"_s, {3, 1}, true);
        QCOMPARE(start.days, (QList<int>{1, 3}));
        QCOMPARE(start.toJson(), (QJsonObject{{u"from"_s, u"08:30"_s},
                                              {u"to"_s, u"18:00"_s},
                                              {u"days"_s, QJsonArray{1, 3}},
                                              {u"connect_at_start"_s, true}}));
        QVERIFY(!KeepUpHours::fromJson({}));
        QVERIFY(!KeepUpHours::fromJson({{u"from"_s, u"8:00"_s}, {u"to"_s, u"18:00"_s}, {u"days"_s, QJsonArray{1}}}));
        QVERIFY(!KeepUpHours::fromJson({{u"from"_s, u"08:00"_s}, {u"to"_s, u"18:00"_s}, {u"days"_s, QJsonArray{}}}));
    }

    void connectsADropAgain()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        QCOMPARE(info().phase, Phase::Watching);
        QVERIFY(info().has);

        // it drops: the first attempt comes a few seconds later
        m_now = monday(10, 30);
        see(u"failed"_s);
        QCOMPARE(info().phase, Phase::Waiting);
        QCOMPARE(info().attempt, 0);
        QCOMPARE(info().droppedAt, monday(10, 30).toSecsSinceEpoch());
        QCOMPARE(info().why, u"openvpn stopped"_s);
        QCOMPARE(info().next, monday(10, 30, 5).toSecsSinceEpoch());
        at(monday(10, 30, 4));
        QCOMPARE(asked(), 0);
        at(monday(10, 30, 5));
        QCOMPARE(asked(), 1);
        QCOMPARE(m_asked->at(0).at(0).toString(), u"acme"_s);
        QCOMPARE(info().phase, Phase::Trying);
        QCOMPARE(info().attempt, 1);

        // on its way, then up: nothing more to do
        see(u"failed"_s, true);
        see(u"connecting"_s);
        QCOMPARE(info().phase, Phase::Trying);
        see(u"connected"_s);
        QCOMPARE(info().phase, Phase::Watching);
        at(monday(11));
        QCOMPARE(asked(), 1);
    }

    void givesUpAfterThreeAttempts()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        see(u"failed"_s);
        // right away, after a minute, after five: each from when the one
        // before failed
        const int delays[] = {5, 60, 300};
        QDateTime t = m_now;
        for (int i = 0; i < 3; ++i) {
            t = t.addSecs(delays[i]);
            at(t.addSecs(-1));
            QCOMPARE(asked(), i);
            at(t);
            QCOMPARE(asked(), i + 1);
            QCOMPARE(info().attempt, i + 1);
            t = t.addSecs(20);
            m_now = t;
            see(u"failed"_s);
        }
        QCOMPARE(info().phase, Phase::GaveUp);
        QCOMPARE(info().attempt, 3);
        QCOMPARE(info().lastTry, t.addSecs(-20).toSecsSinceEpoch());
        QVERIFY(!info().refused);
        at(t.addSecs(3600));
        QCOMPARE(asked(), 3);
        // until the hours end
        at(monday(18, 0, 1));
        QCOMPARE(info().phase, Phase::Off);
    }

    void refusedCredentialsAreNotTriedAgain()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        see(u"failed"_s);
        at(m_now.addSecs(5));
        QCOMPARE(asked(), 1);
        see(u"failed"_s, false, true);
        QCOMPARE(info().phase, Phase::GaveUp);
        QVERIFY(info().refused);
        at(m_now.addSecs(600));
        QCOMPARE(asked(), 1);
    }

    void aFailureBeforeTheServiceCounts()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        see(u"failed"_s);
        at(m_now.addSecs(5));
        QCOMPARE(asked(), 1);
        // 1Password, or the sign-in: the service never had it
        m_keep->attemptFailed(u"acme"_s, u"1Password was not unlocked"_s);
        QCOMPARE(info().phase, Phase::Waiting);
        QCOMPARE(info().why, u"1Password was not unlocked"_s);
        QCOMPARE(info().next, m_now.addSecs(60).toSecsSinceEpoch());
        // one the user started is not counted
        m_keep->attemptFailed(u"acme"_s, u"again"_s);
        QCOMPARE(info().why, u"1Password was not unlocked"_s);
    }

    void anAttemptThatHangsFails()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        see(u"failed"_s);
        at(m_now.addSecs(5));
        see(u"connecting"_s);
        at(m_now.addSecs(KeepUp::AttemptSeconds - 1));
        QCOMPARE(info().phase, Phase::Trying);
        at(m_now.addSecs(1));
        QCOMPARE(info().phase, Phase::Waiting);
        QCOMPARE(info().attempt, 1);
        // still on its way at the next: taken as that attempt
        at(m_now.addSecs(60));
        QCOMPARE(info().phase, Phase::Trying);
        QCOMPARE(info().attempt, 2);
        QCOMPARE(asked(), 1);
    }

    void aDisconnectionIsLeftAlone()
    {
        start(hours(u"08:00"_s, u"18:00"_s, {1, 2, 3, 4, 5}, true));
        m_keep->userDisconnected(u"acme"_s);
        // the state still says up, then on its way down, then down
        again(u"connected"_s, true);
        again(u"connected"_s);
        see(u"disconnecting"_s);
        see({});
        QCOMPARE(info().phase, Phase::Paused);
        at(m_now.addSecs(3600));
        QCOMPARE(asked(), 0);

        // the app opens again: still left alone, even with connecting at
        // the start of the hours
        delete m_asked;
        delete m_keep;
        m_keep = new KeepUp;
        m_keep->setClock([this] { return m_now; });
        m_asked = new QSignalSpy(m_keep, &KeepUp::connectRequested);
        start(hours(u"08:00"_s, u"18:00"_s, {1, 2, 3, 4, 5}, true), {});
        QCOMPARE(info().phase, Phase::Paused);
        QCOMPARE(asked(), 0);

        // the next day's hours begin as usual
        at(monday(18, 30));
        QVERIFY(!Preferences::keepUpPaused(u"acme"_s).isValid());
        at(monday(8).addDays(1));
        QCOMPARE(asked(), 1);
    }

    void theCommandLineDisconnectsToo()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        // not through the app: from up to nothing
        see({});
        QCOMPARE(info().phase, Phase::Paused);
        at(m_now.addSecs(60));
        QCOMPARE(asked(), 0);
        // connected again by the user: kept up again
        m_keep->userConnected(u"acme"_s);
        see(u"connected"_s);
        see(u"failed"_s);
        QCOMPARE(info().phase, Phase::Waiting);
    }

    void stopTryingLeavesItAlone()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        see(u"failed"_s);
        m_keep->stop(u"acme"_s);
        QCOMPARE(info().phase, Phase::Paused);
        at(m_now.addSecs(600));
        QCOMPARE(asked(), 0);
    }

    void connectsAtTheStartOfItsHours()
    {
        m_now = monday(7, 59);
        start(hours(u"08:00"_s, u"18:00"_s, {1, 2, 3, 4, 5}, true), {});
        QCOMPARE(info().phase, Phase::Off);
        at(monday(8));
        QCOMPARE(asked(), 1);
        QCOMPARE(info().phase, Phase::Trying);
        QCOMPARE(info().droppedAt, 0);
        // only once
        see(u"connected"_s);
        at(monday(9));
        QCOMPARE(asked(), 1);
    }

    void connectsWhenTheAppOpensInItsHours()
    {
        start(hours(u"08:00"_s, u"18:00"_s, {1, 2, 3, 4, 5}, true), {});
        at(m_now);
        QCOMPARE(asked(), 1);
    }

    void withoutConnectingAtTheStartNothingHappens()
    {
        m_now = monday(7, 59);
        start(hours(u"08:00"_s, u"18:00"_s), {});
        at(monday(8));
        at(monday(9));
        QCOMPARE(asked(), 0);
        QCOMPARE(info().phase, Phase::Watching);
        // a failure the app did not see happen is not a drop
        delete m_asked;
        delete m_keep;
        m_keep = new KeepUp;
        m_keep->setClock([this] { return m_now; });
        m_asked = new QSignalSpy(m_keep, &KeepUp::connectRequested);
        start(hours(u"08:00"_s, u"18:00"_s), u"failed"_s);
        at(m_now.addSecs(60));
        QCOMPARE(asked(), 0);
    }

    void outsideItsHoursItStaysDown()
    {
        m_now = monday(19);
        start(hours(u"08:00"_s, u"18:00"_s));
        see(u"failed"_s);
        QCOMPARE(info().phase, Phase::Off);
        at(m_now.addSecs(600));
        QCOMPARE(asked(), 0);

        // a drop just before they end is let go when they do
        m_now = monday(17, 59, 58);
        see(u"connected"_s);
        see(u"failed"_s);
        QCOMPARE(info().phase, Phase::Waiting);
        at(monday(18, 0, 3));
        QCOMPARE(info().phase, Phase::Off);
        QCOMPARE(asked(), 0);
        // nor does the next day bring it back
        at(monday(9).addDays(1));
        QCOMPARE(asked(), 0);
    }

    void waitsForANetwork()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        m_keep->setOnline(false);
        see(u"failed"_s);
        QVERIFY(info().offline);
        at(m_now.addSecs(600));
        QCOMPARE(asked(), 0);
        QCOMPARE(info().attempt, 0);
        // given a moment once it is back
        m_keep->setOnline(true);
        at(m_now.addSecs(4));
        QCOMPARE(asked(), 0);
        at(m_now.addSecs(1));
        QCOMPARE(asked(), 1);
    }

    void aServiceThatIsAwaySaysNothing()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        // being updated: no connection seen
        AppState away = state({}, false, false, ServiceState::Kind::NotRunning);
        m_keep->setState(away);
        m_keep->setState(state(u"connected"_s));
        QCOMPARE(info().phase, Phase::Watching);
    }

    void anUpsetConnectionRunsOutOfAttempts()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        // back after one attempt, then down again within a few minutes
        see(u"failed"_s);
        at(m_now.addSecs(5));
        see(u"connected"_s);
        m_now = m_now.addSecs(120);
        see(u"failed"_s);
        QCOMPARE(info().attempt, 1);
        QCOMPARE(info().next, m_now.addSecs(60).toSecsSinceEpoch());
        // up for long enough: from the start again
        at(info().next > 0 ? QDateTime::fromSecsSinceEpoch(info().next) : m_now);
        see(u"connected"_s);
        at(m_now.addSecs(KeepUp::SteadySeconds));
        see(u"failed"_s);
        QCOMPARE(info().attempt, 0);
        QCOMPARE(info().next, m_now.addSecs(5).toSecsSinceEpoch());
    }

    void otherConnectionsAreNotItsBusiness()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        m_keep->setHours({});
        see(u"failed"_s);
        at(m_now.addSecs(600));
        QCOMPARE(asked(), 0);
        QVERIFY(!info().has);
    }

    void saysWhatItDoes()
    {
        start(hours(u"08:00"_s, u"18:00"_s));
        Notices notices;
        notices.update(*m_keep->state());
        m_now = monday(10, 30);
        see(u"failed"_s);
        const ConnectionRow row = m_keep->state()->profiles[0];
        QCOMPARE(Describe::tone(row), Theme::Tone::Again);
        QCOMPARE(Describe::brief(row, m_now.toSecsSinceEpoch()), u"Reconnecting…"_s);
        QVERIFY(Describe::status(row).contains(u"attempt 1 of 3"_s));
        // on its way back: neither failed nor waiting for the user
        QVERIFY(m_keep->state()->anyBusy());
        QCOMPARE(m_keep->state()->failedCount(), 0);
        QVERIFY(!m_keep->state()->needsAttention());

        Notices::Changes c = notices.update(*m_keep->state());
        QCOMPARE(c.posted.size(), 1);
        QCOMPARE(c.posted[0].title, u"Acme dropped: connecting it again"_s);
        // the attempts after are not news
        at(m_now.addSecs(5));
        see(u"failed"_s, true);
        QVERIFY(notices.update(*m_keep->state()).posted.isEmpty());
        see(u"connected"_s);
        c = notices.update(*m_keep->state());
        QCOMPARE(c.posted.size(), 1);
        QCOMPARE(c.posted[0].title, u"Acme is connected again"_s);

        // given up: said once
        see(u"failed"_s);
        at(QDateTime::fromSecsSinceEpoch(info().next));
        see(u"failed"_s, false, true);
        c = notices.update(*m_keep->state());
        QCOMPARE(c.posted.size(), 1);
        QCOMPARE(c.posted[0].title, u"Acme stays disconnected"_s);
        QVERIFY(c.posted[0].body.contains(u"refused"_s));
        QVERIFY(m_keep->state()->needsAttention());
    }

    // ---- StaleFailures: a failure nobody came back to goes on its own

    void aFailureGoesHoursLater()
    {
        StaleFailures stale;
        stale.setClock([this] { return m_now; });
        QSignalSpy dismissed(&stale, &StaleFailures::dismissRequested);
        AppState s = state(u"failed"_s);
        s.profiles[0].since = m_now.toSecsSinceEpoch();
        stale.setState(s);
        at(m_now.addSecs(StaleFailures::KeepSeconds - 60));
        stale.tick();
        QCOMPARE(dismissed.size(), 0);
        at(m_now.addSecs(60));
        stale.tick();
        QCOMPARE(dismissed.size(), 1);
        QCOMPARE(dismissed[0][0].toString(), u"acme"_s);
        // asked once, while its dismissal is on its way
        AppState going = s;
        going.profiles[0].pending = true;
        stale.setState(going);
        stale.tick();
        stale.setState(s);
        QCOMPARE(dismissed.size(), 1);
        // a new failure counts from when it happened
        AppState again = s;
        again.profiles[0].since = m_now.toSecsSinceEpoch();
        stale.setState(again);
        QCOMPARE(dismissed.size(), 1);
        at(m_now.addSecs(StaleFailures::KeepSeconds));
        stale.tick();
        QCOMPARE(dismissed.size(), 2);
    }

    void anOldFailureGoesWhenTheAppOpens()
    {
        StaleFailures stale;
        stale.setClock([this] { return m_now; });
        QSignalSpy dismissed(&stale, &StaleFailures::dismissRequested);
        AppState s = state(u"failed"_s);
        s.profiles[0].since = m_now.addDays(-2).toSecsSinceEpoch();
        stale.setState(s);
        QCOMPARE(dismissed.size(), 1);
    }

    void aFailureInItsHoursWaitsForTheAttempts()
    {
        StaleFailures stale;
        stale.setClock([this] { return m_now; });
        QSignalSpy dismissed(&stale, &StaleFailures::dismissRequested);
        AppState s = state(u"failed"_s);
        s.profiles[0].since = m_now.addDays(-1).toSecsSinceEpoch();
        for (const Phase phase : {Phase::Waiting, Phase::Trying}) {
            s.profiles[0].keepUp.has = true;
            s.profiles[0].keepUp.phase = phase;
            stale.setState(s);
        }
        QCOMPARE(dismissed.size(), 0);
        // given up: like any other
        s.profiles[0].keepUp.phase = Phase::GaveUp;
        stale.setState(s);
        QCOMPARE(dismissed.size(), 1);
    }

    void onlyFailuresGo()
    {
        StaleFailures stale;
        stale.setClock([this] { return m_now; });
        QSignalSpy dismissed(&stale, &StaleFailures::dismissRequested);
        const qint64 old = m_now.addDays(-1).toSecsSinceEpoch();
        const auto with = [&](AppState s) {
            s.profiles[0].since = old;
            stale.setState(s);
        };
        with(state(u"connected"_s));
        with(state(u"reconnecting"_s));
        with(state(u"failed"_s, true));
        // a service that does not answer says nothing of them
        with(state(u"failed"_s, false, false, ServiceState::Kind::NotRunning));
        AppState outside = state(u"connected"_s);
        outside.profiles[0].managed = false;
        outside.profiles[0].external = true;
        with(outside);
        QCOMPARE(dismissed.size(), 0);
        // a Cisco session the gateway no longer takes is over too
        with(state(u"expired"_s));
        QCOMPARE(dismissed.size(), 1);
    }
};

QTEST_GUILESS_MAIN(TestKeepUp)
#include "tst_keepup.moc"
