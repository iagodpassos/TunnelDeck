#include "Backend.h"

#include "tunneldeck.h"

#include <chrono>

using namespace std::chrono_literals;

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
    if (const auto state = AppState::fromJson(json))
        emit stateChanged(*state);
    else
        emit failed();
}
