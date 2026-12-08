#include "Notices.h"

#include "Describe.h"

using namespace Qt::StringLiterals;

namespace {

QString stageOf(const ConnectionRow &row)
{
    if (row.needsCode())
        return u"code"_s;
    if (row.pending && !row.approveNumber.isEmpty())
        return u"approve:"_s + row.approveNumber;
    if (row.pending && row.pendingNeedsUser)
        return u"signin"_s;
    // kept up in its hours: on its way back, or given up on
    if (row.keepUp.retrying())
        return u"retrying"_s;
    if (row.keepUp.phase == KeepUpInfo::Phase::GaveUp && !row.pending && !row.connected())
        return u"gaveup"_s;
    if (row.pending)
        return u"pending"_s;
    if (!row.managed)
        return u"idle"_s;
    if (row.expired())
        return u"expired"_s;
    if (row.failed())
        return u"failed"_s;
    if (row.session == u"reconnecting")
        return u"reconnecting"_s;
    if (row.connected())
        return u"connected"_s;
    return u"busy"_s;
}

} // namespace

Notices::Changes Notices::update(const AppState &state, qint64 now)
{
    Changes out;
    // a service that does not answer (restarting, being updated, not yet
    // taking this copy of the app) says nothing of the connections: what is
    // up only looks down. The next state it gives is compared with the last
    // one it gave.
    if (state.service.kind != ServiceState::Kind::Running)
        return out;
    QHash<QString, QString> stages;
    for (const ConnectionRow &row : state.profiles) {
        if (row.id.isEmpty() || row.external)
            continue;
        const QString stage = stageOf(row);
        stages.insert(row.id, stage);
        const QString before = m_stages.value(row.id, u"idle"_s);
        const bool wasUp = m_up.contains(row.id);
        if (stage == u"connected" && !wasUp)
            m_up.insert(row.id, row.since > 0 ? qMin(row.since, now) : now);
        if (!m_started || stage == before)
            continue;

        const QString name = Describe::name(row);
        const auto post = [&](const QString &id, const QString &title, const QString &body, Notice::Action action,
                              Notice::Kind kind) {
            out.posted.append({id + u'-' + row.id, title, body, Describe::key(row), row.id, action, kind});
        };
        // what asked for the user is over
        if (before == u"code")
            out.withdrawn.append(u"code-"_s + row.id);
        if (before.startsWith(u"approve:") || before == u"signin")
            out.withdrawn.append(u"signin-"_s + row.id);

        if (stage == u"code") {
            post(u"code"_s, tr("%1 asks for a one-time code").arg(name), tr("Click to type it in."), Notice::Action::Code,
                 Notice::Kind::Input);
        } else if (stage.startsWith(u"approve:")) {
            post(u"signin"_s, tr("Approve the sign-in to %1").arg(name),
                 tr("Type %1 in your authenticator app.").arg(row.approveNumber), Notice::Action::Open,
                 Notice::Kind::Input);
        } else if (stage == u"signin") {
            post(u"signin"_s, tr("The sign-in to %1 needs you").arg(name), tr("Click to show its window."),
                 Notice::Action::SignIn, Notice::Kind::Input);
        } else if (stage == u"failed") {
            const bool wentDown = before == u"connected" || before == u"reconnecting";
            post(u"state"_s, wentDown ? tr("%1 went down").arg(name) : tr("%1 could not connect").arg(name),
                 row.detail, Notice::Action::Open, Notice::Kind::Trouble);
            m_down.remove(row.id);
            m_up.remove(row.id);
        } else if (stage == u"expired") {
            post(u"state"_s, tr("The session of %1 expired").arg(name), row.detail, Notice::Action::Open,
                 Notice::Kind::Trouble);
            m_down.insert(row.id);
            m_up.remove(row.id);
        } else if (stage == u"retrying") {
            // only as it drops: the attempts after are not news
            if (before == u"connected" || before == u"reconnecting") {
                post(u"state"_s, tr("%1 dropped: connecting it again").arg(name), row.detail, Notice::Action::Open,
                     Notice::Kind::Trouble);
                m_down.insert(row.id);
            }
            m_up.remove(row.id);
        } else if (stage == u"gaveup") {
            const KeepUpInfo &k = row.keepUp;
            post(u"state"_s, tr("%1 stays disconnected").arg(name),
                 k.refused ? tr("The gateway refused the credentials: it is not tried again.")
                           : tr("%n attempt(s) to connect it again failed: %1", nullptr, k.attempt).arg(k.why),
                 Notice::Action::Open, Notice::Kind::Trouble);
            m_down.remove(row.id);
            m_up.remove(row.id);
        } else if (stage == u"reconnecting" && before == u"connected") {
            post(u"state"_s, tr("%1 lost its connection").arg(name), tr("Reconnecting…"), Notice::Action::Open,
                 Notice::Kind::Trouble);
            m_down.insert(row.id);
        } else if (stage == u"connected" && m_down.contains(row.id)) {
            post(u"state"_s, tr("%1 is connected again").arg(name),
                 row.iface.isEmpty() ? QString() : tr("Back on %1.").arg(row.iface), Notice::Action::Open,
                 Notice::Kind::Back);
            m_down.remove(row.id);
        } else if (stage == u"connected" && !wasUp) {
            post(u"state"_s, tr("%1 is connected").arg(name),
                 row.iface.isEmpty() ? QString()
                                     : tr("On %1, with %n route(s).", nullptr, int(row.routes.size())).arg(row.iface),
                 Notice::Action::Open, Notice::Kind::Activity);
        } else if (stage == u"idle") {
            m_down.remove(row.id);
            if (wasUp) {
                // in place of what it said while up
                post(u"state"_s, tr("%1 is disconnected").arg(name),
                     tr("It was up for %1.").arg(Describe::duration(now - m_up.value(row.id))), Notice::Action::Open,
                     Notice::Kind::Activity);
                m_up.remove(row.id);
            } else {
                // let go by the user after a failure: nothing more to say about it
                out.withdrawn.append(u"state-"_s + row.id);
            }
        }
    }
    m_stages = stages;
    m_started = true;
    return out;
}
