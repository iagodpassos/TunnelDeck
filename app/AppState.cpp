#include "AppState.h"

#include "ServiceText.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>

using namespace Qt::StringLiterals;

namespace {

QStringList strings(const QJsonValue &v)
{
    QStringList out;
    for (const QJsonValue item : v.toArray())
        out.append(item.toString());
    return out;
}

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
    s.reason = ServiceText::translate(o["reason"_L1].toString());
    s.dev = o["dev"_L1].toBool();
    return s;
}

} // namespace

LicenseInfo LicenseInfo::fromJson(const QJsonObject &o)
{
    static const QHash<QString, LicenseInfo::State> states{
        {u"self_built"_s, State::SelfBuilt}, {u"trial"_s, State::Trial},       {u"licensed"_s, State::Licensed},
        {u"grace"_s, State::Grace},          {u"required"_s, State::Required},
    };
    LicenseInfo l;
    l.state = states.value(o["state"_L1].toString(), State::Unknown);
    l.until = QDate::fromString(o["until"_L1].toString(), Qt::ISODate);
    l.daysLeft = o["days_left"_L1].toInt();
    l.notCovered = o["reason"_L1].toString() == "not_covered"_L1;
    const QJsonObject license = o["license"_L1].toObject();
    l.has = !license.isEmpty();
    l.organization = license["kind"_L1].toString() == "organization"_L1;
    l.id = license["id"_L1].toString();
    l.name = license["name"_L1].toString();
    l.email = license["email"_L1].toString();
    l.org = license["org"_L1].toString();
    l.seats = license["seats"_L1].toInt();
    l.updatesUntil = QDate::fromString(license["updates_until"_L1].toString(), Qt::ISODate);
    l.updatesEnded = license["updates_ended"_L1].toBool();
    l.covers = license["covers"_L1].toBool();
    l.system = license["system"_L1].toBool();
    l.problem = ServiceText::translate(o["problem"_L1].toString());
    l.buyUrl = o["buy_url"_L1].toString();
    return l;
}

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
    s.license = LicenseInfo::fromJson(root["license"_L1].toObject());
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
            // the step stays as it is: Describe puts it into words
            row.detail = row.session == "connecting"_L1 ? session["step"_L1].toString()
                                                         : ServiceText::translate(session["reason"_L1].toString());
            row.codeUntil = session["until"_L1].toInteger();
            row.codeKind = session["kind"_L1].toString();
            row.codePrompt = session["prompt"_L1].toString().simplified().left(200);
            row.refused = session["refused"_L1].toBool();
            row.since = session["since"_L1].toInteger();
            row.routes = strings(session["routes"_L1]);
            row.dnsDomains = strings(session["dns_domains"_L1]);
            const QJsonObject pushed = session["pushed"_L1].toObject();
            row.offeredRoutes = strings(pushed["routes"_L1]);
            row.offeredDns = strings(pushed["dns"_L1]);
            row.offeredDomains = strings(pushed["domains"_L1]);
            row.offeredEverything = pushed["redirect_gateway"_L1].toBool();
            for (const QJsonValue d : session["dropped"_L1].toArray())
                row.dropped.append(d.toObject()["directive"_L1].toString());
            row.discovery = session["discovery"_L1].toBool();
            for (const QJsonValue w : o["warnings"_L1].toArray())
                row.warnings.append(ServiceText::translate(w.toString()));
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
        s.leftovers.append({ServiceText::translate(o["text"_L1].toString()), o["blocking"_L1].toBool(),
                            !o["remedy"_L1].toString().isEmpty()});
    }
    for (const QJsonValue v : root["problems"_L1].toArray())
        s.problems.append(ServiceText::translate(v.toString()));
    return s;
}

void AppState::markPending(const QHash<QString, Pending> &pending)
{
    for (ConnectionRow &r : profiles) {
        const auto it = pending.constFind(r.id);
        r.pending = it != pending.constEnd();
        r.pendingText = r.pending ? it->text : QString();
        r.approveNumber = r.pending ? it->number : QString();
        r.pendingNeedsUser = r.pending && it->needsUser;
    }
}

const ConnectionRow *AppState::find(const QString &id) const
{
    for (const ConnectionRow &r : profiles) {
        if (!id.isEmpty() && r.id == id)
            return &r;
    }
    return nullptr;
}

int AppState::connectedCount() const
{
    const auto count = std::count_if(profiles.begin(), profiles.end(), [](const ConnectionRow &r) {
        return r.connected();
    });
    return int(count + unmatched.size());
}

bool AppState::anyBusy() const
{
    return std::any_of(profiles.begin(), profiles.end(),
                       [](const ConnectionRow &r) { return r.busy() || r.pending || r.keepUp.retrying(); });
}

int AppState::waitingForUser() const
{
    return int(std::count_if(profiles.begin(), profiles.end(), [](const ConnectionRow &r) {
        return r.needsCode() || r.pendingNeedsUser;
    }));
}

int AppState::failedCount() const
{
    // one on its way back up is not counted yet
    return int(std::count_if(profiles.begin(), profiles.end(),
                             [](const ConnectionRow &r) { return r.failed() && !r.pending && !r.keepUp.retrying(); }));
}

bool AppState::needsAttention() const
{
    return !problems.isEmpty()
        || std::any_of(leftovers.begin(), leftovers.end(), [](const Leftover &l) { return l.blocking; })
        || std::any_of(profiles.begin(), profiles.end(), [](const ConnectionRow &r) {
               return (r.failed() && !r.keepUp.retrying()) || r.needsCode();
           });
}
