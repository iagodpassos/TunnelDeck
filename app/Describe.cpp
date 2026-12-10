#include "Describe.h"

#include "ServiceText.h"

#include <QLocale>

using namespace Qt::StringLiterals;
using Theme::Tone;

QString Describe::name(const ConnectionRow &row)
{
    // without a name, all that is known is its type
    return row.name.isEmpty() ? tr("Other %1").arg(row.stack) : row.name;
}

QString Describe::key(const ConnectionRow &row)
{
    return row.id.isEmpty() ? u"\x1f"_s + row.name + u'\x1f' + row.stack : row.id;
}

QString Describe::initials(const ConnectionRow &row, const AppState &state)
{
    QStringList names;
    for (const ConnectionRow &r : state.profiles)
        names.append(r.name);
    const QString letters = Theme::initials(name(row), row.id.isEmpty() ? QStringList() : names);
    return letters.isEmpty() ? u"?"_s : letters;
}

QString Describe::status(const ConnectionRow &row)
{
    if (row.pending)
        return row.pendingText.isEmpty() ? tr("Reading the credentials…") : row.pendingText;
    if (row.external)
        return row.iface.isEmpty() ? tr("Connected outside TunnelDeck")
                                   : tr("Connected outside TunnelDeck (%1)").arg(row.iface);
    if (row.keepUp.phase == KeepUpInfo::Phase::Waiting) {
        if (row.keepUp.offline)
            return tr("Waiting for a network to connect again");
        return tr("Connecting again soon (attempt %1 of %2)").arg(row.keepUp.attempt + 1).arg(row.keepUp.attempts);
    }
    if (!row.managed)
        return tr("Disconnected");
    if (row.session == u"connected") {
        if (row.discovery)
            return tr("Connected on %1, discovering: nothing applied").arg(row.iface);
        return tr("Connected on %1 with %n route(s)", nullptr, int(row.routes.size())).arg(row.iface);
    }
    if (row.session == u"starting")
        return tr("Starting…");
    if (row.session == u"connecting")
        return row.detail.isEmpty() ? tr("Connecting…") : tr("Connecting (%1)…").arg(ServiceText::step(row.detail));
    if (row.session == u"reconnecting")
        return tr("Reconnecting (%1)…").arg(row.detail);
    if (row.needsCode())
        return tr("Waiting for the one-time code…");
    if (row.session == u"disconnecting")
        return tr("Disconnecting…");
    if (row.expired())
        return tr("Expired: %1").arg(row.detail);
    if (row.failed())
        return tr("Failed: %1").arg(row.detail);
    return row.session;
}

QString Describe::brief(const ConnectionRow &row, qint64 now)
{
    if (row.pending) {
        if (!row.approveNumber.isEmpty())
            return tr("Approve on your phone: %1").arg(row.approveNumber);
        return status(row);
    }
    if (row.external)
        return tr("Connected outside TunnelDeck");
    if (row.keepUp.phase == KeepUpInfo::Phase::Waiting)
        return tr("Reconnecting…");
    if (!row.managed)
        return tr("Disconnected");
    if (row.session == u"connected") {
        if (row.discovery)
            return tr("Connected, discovering");
        return row.since > 0 ? tr("Connected for %1").arg(duration(now - row.since)) : tr("Connected");
    }
    if (row.session == u"starting" || row.session == u"connecting")
        return tr("Connecting…");
    if (row.session == u"reconnecting")
        return tr("Reconnecting…");
    if (row.needsCode())
        return tr("Needs a one-time code");
    if (row.session == u"disconnecting")
        return tr("Disconnecting…");
    if (row.expired())
        return tr("Session expired");
    if (row.failed())
        return row.detail.isEmpty() ? tr("Failed") : tr("Failed: %1").arg(row.detail);
    return row.session;
}

Tone Describe::tone(const ConnectionRow &row)
{
    if (row.pending)
        return row.pendingNeedsUser ? Tone::Input : Tone::Busy;
    if (row.external)
        return Tone::Up;
    if (row.keepUp.phase == KeepUpInfo::Phase::Waiting)
        return Tone::Again;
    if (!row.managed)
        return Tone::Idle;
    if (row.session == u"connected")
        return Tone::Up;
    if (row.session == u"reconnecting")
        return Tone::Again;
    if (row.needsCode())
        return Tone::Input;
    if (row.expired())
        return Tone::Warning;
    if (row.failed())
        return Tone::Failed;
    return Tone::Busy;
}

QString Describe::duration(qint64 seconds)
{
    seconds = qMax<qint64>(0, seconds);
    const qint64 minutes = seconds / 60;
    const qint64 hours = minutes / 60;
    const qint64 days = hours / 24;
    if (minutes < 1)
        return tr("%n s", nullptr, int(seconds));
    if (hours < 1)
        return tr("%n min", nullptr, int(minutes));
    if (days < 1)
        return tr("%1 h %2 min").arg(hours).arg(minutes % 60);
    return tr("%1 d %2 h").arg(days).arg(hours % 24);
}

QString Describe::summary(const AppState &state)
{
    const int up = state.connectedCount();
    QStringList parts{up > 0 ? tr("%n connected", nullptr, up) : tr("Nothing connected")};
    if (const int waiting = state.waitingForUser(); waiting > 0)
        parts.append(tr("%n waiting for you", nullptr, waiting));
    if (const int failed = state.failedCount(); failed > 0)
        parts.append(tr("%n failed", nullptr, failed));
    return parts.join(u" · "_s);
}

QString Describe::service(const ServiceState &s)
{
    switch (s.kind) {
    case ServiceState::Kind::Running:
        return s.dev ? tr("Service running (%1, development)").arg(s.version) : tr("Service running (%1)").arg(s.version);
    case ServiceState::Kind::NotRunning:
        return tr("The service is not installed or not running");
    case ServiceState::Kind::Outdated:
        return tr("The installed service (%1) needs to be updated").arg(s.version);
    case ServiceState::Kind::Unauthorized:
        return tr("This copy of TunnelDeck is not registered with the service (%1)").arg(s.version);
    case ServiceState::Kind::Replaced:
        return tr("A new copy of TunnelDeck took this one's place: open it again to use it. The connections stay up.");
    case ServiceState::Kind::Failed:
        break;
    }
    return tr("The service could not be reached: %1").arg(s.reason);
}

QString Describe::day(const QDate &day)
{
    // the month's name in the language of the words around it, which is
    // the system's only when there is a translation for it
    const QLocale words(tr("en_US", "the locale of this translation, for the names of the months"));
    return words.toString(day, tr("MMMM d, yyyy", "a date's pattern for QLocale, as in February 7, 2027"));
}

QString Describe::license(const LicenseInfo &l)
{
    switch (l.state) {
    case LicenseInfo::State::Unknown:
        return {};
    case LicenseInfo::State::SelfBuilt:
        return tr("This copy was compiled with licensing turned off.");
    case LicenseInfo::State::Trial:
        return tr("Evaluation: %n day(s) left, until %1.", nullptr, l.daysLeft).arg(day(l.until));
    case LicenseInfo::State::Licensed:
        return tr("Licensed to %1.").arg(l.organization ? l.org : l.name);
    case LicenseInfo::State::Grace:
        return tr("This version came out after your license's updates ended, on %1. It opens new connections for "
                  "%n more day(s), until %2: renew the license, or go back to an earlier version.",
                  nullptr, l.daysLeft)
            .arg(day(l.updatesUntil), day(l.until));
    case LicenseInfo::State::Required:
        if (l.notCovered)
            return tr("This version came out after your license's updates ended, on %1, so it no longer opens new "
                      "connections: renew the license, or go back to an earlier version. The connections that are "
                      "up stay up.")
                .arg(day(l.updatesUntil));
        return tr("The evaluation is over, so TunnelDeck no longer opens new connections. The ones that are up stay "
                  "up, and disconnecting always works.");
    }
    return {};
}

Theme::Tone Describe::tone(const LicenseInfo &l)
{
    switch (l.state) {
    case LicenseInfo::State::Licensed:
        return Theme::Tone::Up;
    case LicenseInfo::State::Trial:
        return l.daysLeft <= 7 ? Theme::Tone::Warning : Theme::Tone::Idle;
    case LicenseInfo::State::Grace:
        return Theme::Tone::Warning;
    case LicenseInfo::State::Required:
        return Theme::Tone::Failed;
    default:
        return Theme::Tone::Idle;
    }
}

QString Describe::licensee(const LicenseInfo &l)
{
    if (!l.has)
        return {};
    if (l.organization)
        return tr("%1, %n seat(s)", nullptr, l.seats).arg(l.org);
    return u"%1 (%2)"_s.arg(l.name, l.email);
}
