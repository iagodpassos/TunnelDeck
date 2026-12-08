#pragma once

#include "AppState.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QHash>
#include <QSet>

// Something worth telling the user while they look elsewhere.
struct Notice
{
    enum class Action { Open, Code, SignIn };
    // what the user can turn off in the settings
    enum class Kind {
        Input,   // a code, an approval, a sign-in asks for the user
        Trouble, // failed, went down, expired
        Back,    // up again
        Activity, // connected or disconnected as asked
    };

    // a newer one with the same id takes its place
    QString id;
    QString title;
    QString body;
    // where a click leads: the connection, as Describe::key()
    QString key;
    QString profileId;
    Action action = Action::Open;
    Kind kind = Kind::Trouble;
};

// What changed from one state to the next that the user should hear of: a
// code or an approval asked for, a connection that failed, went down, came
// back. Nothing on the first state: it is what was already there.
class Notices
{
    Q_DECLARE_TR_FUNCTIONS(Notices)

public:
    struct Changes
    {
        QList<Notice> posted;
        // ids of notices no longer true: the code was given, the sign-in went on
        QStringList withdrawn;
    };

    // now: seconds since the epoch, for how long a connection was up
    Changes update(const AppState &state, qint64 now = QDateTime::currentSecsSinceEpoch());

private:
    bool m_started = false;
    QHash<QString, QString> m_stages;
    // went down or expired, and not back yet
    QSet<QString> m_down;
    // up, and since when: what a disconnection says
    QHash<QString, qint64> m_up;
};
