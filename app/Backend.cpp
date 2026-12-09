#include "Backend.h"
#include "Reopen.h"
#include "ServiceText.h"

#include "tunneldeck.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>

#include <chrono>
#include <mutex>
#include <utility>
#include <thread>

using namespace std::chrono_literals;
using namespace Qt::StringLiterals;

Backend::Backend(QObject *parent)
    : QObject(parent)
{
    m_pool.setMaxThreadCount(1);
    m_timer.setInterval(10s);
    connect(&m_timer, &QTimer::timeout, this, &Backend::refresh);
}

// Shared with the thread that waits on the service, which outlives this
// object: it is told to stop before this object goes.
struct Backend::Watcher
{
    std::mutex mutex;
    bool stopped = false;
};

Backend::~Backend()
{
    if (m_watcher) {
        std::lock_guard lock(m_watcher->mutex);
        m_watcher->stopped = true;
    }
    // the worker refers to this object
    m_pool.waitForDone();
}

void Backend::start()
{
    refresh();
    m_timer.start();
    watch();
}

void Backend::watch()
{
    m_watcher = std::make_shared<Watcher>();
    // a thread of its own: each wait lasts up to half a minute, and the pool
    // is for reading the state
    std::thread([watcher = m_watcher, self = this] {
        quint64 seen = 0;
        for (;;) {
            char *raw = td_watch(seen);
            const QJsonObject out = QJsonDocument::fromJson(QByteArray(raw)).object();
            td_string_free(raw);
            const bool ok = out[u"ok"_s].toBool();
            const auto now = ok ? quint64(out[u"changes"_s].toInteger()) : seen;
            {
                std::lock_guard lock(watcher->mutex);
                if (watcher->stopped)
                    return;
                if (ok && now != seen)
                    QMetaObject::invokeMethod(self, &Backend::refresh, Qt::QueuedConnection);
            }
            seen = now;
            // no service, or another version of it: the timer goes on
            // reading the state meanwhile
            if (!ok)
                std::this_thread::sleep_for(5s);
        }
    }).detach();
}

void Backend::refresh()
{
    if (m_busy) {
        m_stale = true;
        return;
    }
    m_busy = true;
    m_pool.start([this] {
        char *raw = td_state_json();
        const QByteArray json(raw);
        td_string_free(raw);
        QMetaObject::invokeMethod(this, [this, json] { finish(json); }, Qt::QueuedConnection);
    });
}

void Backend::expectService()
{
    m_expecting.setRemainingTime(20s);
    refresh();
    pace(false);
}

void Backend::finish(const QByteArray &json)
{
    m_busy = false;
    if (m_stale) {
        m_stale = false;
        refresh();
    }
    m_last = AppState::fromJson(json);
    if (!m_last) {
        pace(false);
        emit failed();
        return;
    }
    // the service turns a replaced copy away: updating it would not help
    if (m_last->service.kind != ServiceState::Kind::Running && Reopen::needed())
        m_last->service.kind = ServiceState::Kind::Replaced;
    signInAgain();
    publish();
    for (const QString &id : std::exchange(m_early, {}))
        connectProfile(id);
}

void Backend::setKeptUp(const QSet<QString> &ids)
{
    m_keptUp = ids;
}

void Backend::signInAgain()
{
    for (const ConnectionRow &r : std::as_const(m_last->profiles)) {
        // kept up in its hours: KeepUp has it
        if (r.kind != u"cisco" || m_keptUp.contains(r.id))
            continue;
        const QString before = m_sessions.value(r.id);
        m_sessions.insert(r.id, r.session);
        if (r.connected())
            m_signedInAgain.remove(r.id);
        // only when it was seen up: one that expired before the app started
        // waits for the user; and only once, should the sign-in not hold
        const bool justExpired = r.expired() && !before.isEmpty() && before != u"expired";
        if (justExpired && !m_signedInAgain.contains(r.id) && !m_pending.contains(r.id)) {
            m_signedInAgain.insert(r.id);
            signIn(r.id);
        }
    }
}

void Backend::publish()
{
    if (!m_last)
        return;
    AppState state = *m_last;
    state.markPending(m_pending);
    pace(state.anyBusy());
    emit stateChanged(state);
}

void Backend::pace(bool busy)
{
    if (m_last && m_last->service.kind == ServiceState::Kind::Running)
        m_expecting = QDeadlineTimer();
    if (!m_expecting.hasExpired())
        m_timer.setInterval(500ms);
    else
        // a connection on its way is followed closely
        m_timer.setInterval(busy ? 1s : 10s);
}

void Backend::connectQuietly(const QString &id)
{
    m_quiet.insert(id);
    connectProfile(id);
}

void Backend::connectProfile(const QString &id)
{
    // asked before the state was first read (tunneldeckctl opens the app
    // for it): whether it signs in first is not known yet
    if (!m_last) {
        m_early.insert(id);
        return;
    }
    {
        for (const ConnectionRow &r : std::as_const(m_last->profiles)) {
            if (r.id == id && r.kind == u"cisco") {
                if (!m_pending.contains(id))
                    signIn(id);
                return;
            }
        }
    }
    act(id, true);
}

void Backend::signIn(const QString &id)
{
    m_pending.insert(id, Pending{});
    publish();
    emit signInNeeded(id);
}

void Backend::signInStage(const QString &id, const QString &text, const QString &number, bool needsUser)
{
    if (!m_pending.contains(id))
        return;
    m_pending.insert(id, {text, number, needsUser});
    publish();
}

void Backend::signInFinished(const QString &id, const QString &error)
{
    m_pending.remove(id);
    if (!error.isEmpty())
        connectionFailed(id, error);
    else
        m_quiet.remove(id);
    emit connectEnded(id, error);
    publish();
    refresh();
}

void Backend::connectionFailed(const QString &id, const QString &error)
{
    // the window asks for the master password, and connects it again
    if (const ServiceText::Vault vault = ServiceText::vault(error); vault != ServiceText::Vault::Fine) {
        m_quiet.remove(id);
        emit vaultNeeded(id, vault == ServiceText::Vault::Missing);
        emit connectFailed(id, error);
        return;
    }
    // KeepUp says it when it gives up, not at each attempt
    if (!m_quiet.remove(id))
        emit actionFailed(name(id), error);
    emit connectFailed(id, error);
}

void Backend::disconnectProfile(const QString &id)
{
    act(id, false);
}

void Backend::act(const QString &id, bool connecting)
{
    if (id.isEmpty() || m_pending.contains(id))
        return;
    if (!connecting)
        m_quiet.remove(id);
    m_pending.insert(id, Pending{});
    publish();
    const QByteArray raw = id.toUtf8();
    run(id, [raw, connecting] { return connecting ? td_connect(raw.constData()) : td_disconnect(raw.constData()); },
        connecting);
}

void Backend::answer(const QString &id, const QString &code)
{
    if (id.isEmpty())
        return;
    const QByteArray raw = id.toUtf8();
    const QByteArray rawCode = code.toUtf8();
    run(id, [raw, rawCode] { return td_answer(raw.constData(), rawCode.constData()); });
}

void Backend::run(const QString &id, std::function<char *()> call, bool connecting)
{
    // Waiting for 1Password may take minutes: not on the pool that reads the
    // state, and not something quitting has to wait for.
    std::thread([guard = QPointer(this), id, call = std::move(call), connecting] {
        char *result = call();
        const QByteArray json(result);
        td_string_free(result);
        // checked on the main thread, where the backend lives and dies
        QMetaObject::invokeMethod(
            qApp, [guard, id, json, connecting] { if (guard) guard->actionDone(id, json, connecting); },
            Qt::QueuedConnection);
    }).detach();
}

void Backend::actionDone(const QString &id, const QByteArray &json, bool connecting)
{
    m_pending.remove(id);
    const QJsonObject result = QJsonDocument::fromJson(json).object();
    QString error;
    if (!result["ok"_L1].toBool()) {
        error = result["error"_L1].toString();
        if (error.isEmpty())
            error = tr("Unknown error");
        if (connecting)
            connectionFailed(id, error);
        else
            emit actionFailed(name(id), error);
    } else if (connecting) {
        // what follows is the service's to say
        m_quiet.remove(id);
    }
    if (connecting)
        emit connectEnded(id, error);
    publish();
    refresh();
}

QString Backend::name(const QString &id) const
{
    if (m_last) {
        for (const ConnectionRow &r : std::as_const(m_last->profiles)) {
            if (r.id == id)
                return r.name;
        }
    }
    return id;
}
