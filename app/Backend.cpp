#include "Backend.h"

#include "tunneldeck.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>

#include <chrono>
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

Backend::~Backend()
{
    // the worker refers to this object
    m_pool.waitForDone();
}

void Backend::start()
{
    refresh();
    m_timer.start();
}

void Backend::refresh()
{
    if (m_busy)
        return;
    m_busy = true;
    m_pool.start([this] {
        char *raw = td_state_json();
        const QByteArray json(raw);
        td_string_free(raw);
        QMetaObject::invokeMethod(this, [this, json] { finish(json); }, Qt::QueuedConnection);
    });
}

void Backend::finish(const QByteArray &json)
{
    m_busy = false;
    m_last = AppState::fromJson(json);
    if (!m_last) {
        emit failed();
        return;
    }
    publish();
}

void Backend::publish()
{
    if (!m_last)
        return;
    AppState state = *m_last;
    state.markPending(m_pending);
    // a connection on its way is followed closely
    m_timer.setInterval(state.anyBusy() ? 1s : 10s);
    emit stateChanged(state);
}

void Backend::connectProfile(const QString &id)
{
    act(id, true);
}

void Backend::disconnectProfile(const QString &id)
{
    act(id, false);
}

void Backend::act(const QString &id, bool connecting)
{
    if (id.isEmpty() || m_pending.contains(id))
        return;
    m_pending.insert(id);
    publish();
    const QByteArray raw = id.toUtf8();
    run(id, [raw, connecting] { return connecting ? td_connect(raw.constData()) : td_disconnect(raw.constData()); });
}

void Backend::answer(const QString &id, const QString &code)
{
    if (id.isEmpty())
        return;
    const QByteArray raw = id.toUtf8();
    const QByteArray rawCode = code.toUtf8();
    run(id, [raw, rawCode] { return td_answer(raw.constData(), rawCode.constData()); });
}

void Backend::run(const QString &id, std::function<char *()> call)
{
    // Waiting for 1Password may take minutes: not on the pool that reads the
    // state, and not something quitting has to wait for.
    std::thread([guard = QPointer(this), id, call = std::move(call)] {
        char *result = call();
        const QByteArray json(result);
        td_string_free(result);
        // checked on the main thread, where the backend lives and dies
        QMetaObject::invokeMethod(
            qApp, [guard, id, json] { if (guard) guard->actionDone(id, json); }, Qt::QueuedConnection);
    }).detach();
}

void Backend::actionDone(const QString &id, const QByteArray &json)
{
    m_pending.remove(id);
    const QJsonObject result = QJsonDocument::fromJson(json).object();
    if (!result["ok"_L1].toBool()) {
        QString name = id;
        if (m_last) {
            for (const ConnectionRow &r : std::as_const(m_last->profiles)) {
                if (r.id == id)
                    name = r.name;
            }
        }
        const QString error = result["error"_L1].toString();
        emit actionFailed(name, error.isEmpty() ? tr("Unknown error") : error);
    }
    publish();
    refresh();
}
