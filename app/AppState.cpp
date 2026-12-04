#include "AppState.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>

using namespace Qt::StringLiterals;

namespace {

ServiceState readService(const QJsonObject &o)
{
    static const QHash<QString, ServiceState::Kind> kinds{
        {u"running"_s, ServiceState::Kind::Running},
        {u"not_running"_s, ServiceState::Kind::NotRunning},
        {u"outdated"_s, ServiceState::Kind::Outdated},
        {u"unauthorized"_s, ServiceState::Kind::Unauthorized},
    };
    ServiceState s;
    s.kind = kinds.value(o["state"_L1].toString(), ServiceState::Kind::Failed);
    s.version = o["version"_L1].toString();
    s.reason = o["reason"_L1].toString();
    s.dev = o["dev"_L1].toBool();
    return s;
}

} // namespace

std::optional<AppState> AppState::fromJson(const QByteArray &json)
{
    const QJsonDocument doc = QJsonDocument::fromJson(json);
    if (!doc.isObject())
        return std::nullopt;
    const QJsonObject root = doc.object();
    if (!root["service"_L1].isObject() || !root["profiles"_L1].isArray())
        return std::nullopt;

    AppState s;
    s.service = readService(root["service"_L1].toObject());
    for (const QJsonValue v : root["profiles"_L1].toArray()) {
        const QJsonObject o = v.toObject();
        ConnectionRow row;
        row.id = o["id"_L1].toString();
        row.name = o["name"_L1].toString();
        row.kind = o["stack"_L1].toString();
        row.stack = o["stack_label"_L1].toString();
        row.iface = o["iface"_L1].toString();
        row.primary = o["primary"_L1].toBool();
        row.external = o["state"_L1].toString() == "external"_L1;
        row.managed = o["state"_L1].toString() == "managed"_L1;
        if (row.managed) {
            const QJsonObject session = o["session"_L1].toObject();
            row.session = session["state"_L1].toString();
            row.detail = session[row.session == "connecting"_L1 ? "step"_L1 : "reason"_L1].toString();
            row.codeUntil = session["until"_L1].toInteger();
            row.routes = int(session["routes"_L1].toArray().size());
            row.discovery = session["discovery"_L1].toBool();
            for (const QJsonValue w : o["warnings"_L1].toArray())
                row.warnings.append(w.toString());
        }
        s.profiles.append(row);
    }
    for (const QJsonValue v : root["unmatched"_L1].toArray()) {
        const QJsonObject o = v.toObject();
        ConnectionRow row;
        row.name = o["conn"_L1].toString();
        row.kind = o["stack"_L1].toString();
        row.stack = o["stack_label"_L1].toString();
        row.iface = o["iface"_L1].toString();
        row.external = true;
        s.unmatched.append(row);
    }
    for (const QJsonValue v : root["dirt"_L1].toArray()) {
        const QJsonObject o = v.toObject();
        s.leftovers.append({o["text"_L1].toString(), o["blocking"_L1].toBool()});
    }
    for (const QJsonValue v : root["problems"_L1].toArray())
        s.problems.append(v.toString());
    return s;
}

void AppState::markPending(const QHash<QString, QString> &pending)
{
    for (ConnectionRow &r : profiles) {
        r.pending = pending.contains(r.id);
        r.pendingText = pending.value(r.id);
    }
}

bool AppState::primaryConnected() const
{
    return std::any_of(profiles.begin(), profiles.end(),
                       [](const ConnectionRow &r) { return r.primary && r.connected(); });
}

int AppState::othersConnected() const
{
    const auto count = std::count_if(profiles.begin(), profiles.end(), [](const ConnectionRow &r) {
        return !r.primary && r.connected();
    });
    return int(count + unmatched.size());
}

bool AppState::anyBusy() const
{
    return std::any_of(profiles.begin(), profiles.end(),
                       [](const ConnectionRow &r) { return r.busy() || r.pending; });
}

bool AppState::needsAttention() const
{
    return !problems.isEmpty()
        || std::any_of(leftovers.begin(), leftovers.end(), [](const Leftover &l) { return l.blocking; })
        || std::any_of(profiles.begin(), profiles.end(),
                       [](const ConnectionRow &r) { return r.failed() || r.needsCode(); });
}
