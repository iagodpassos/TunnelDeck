#pragma once

#include <QByteArray>
#include <QDate>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

#include <optional>

struct ServiceState
{
    // Replaced: the app's own, never the service's (see Reopen)
    enum class Kind { Running, NotRunning, Outdated, Unauthorized, Failed, Replaced };

    Kind kind = Kind::Failed;
    QString version;
    QString reason;
    bool dev = false;
};

// What keeping a connection up in its hours does for it now (KeepUp).
struct KeepUpInfo
{
    enum class Phase {
        // no hours, or outside them
        Off,
        // inside them, with nothing to do
        Watching,
        // it dropped: the next attempt comes at `next`
        Waiting,
        // an attempt is under way
        Trying,
        // the attempts ran out, or the gateway refused the credentials
        GaveUp,
        // the user disconnected it: left alone until the hours end
        Paused,
    };
    // the profile has hours
    bool has = false;
    // "08:00", "18:00"
    QString from;
    QString to;
    // "Mon, Tue, Wed"
    QString days;
    Phase phase = Phase::Off;
    // attempts made, of how many
    int attempt = 0;
    int attempts = 0;
    // in seconds since the epoch
    qint64 next = 0;
    qint64 droppedAt = 0;
    qint64 lastTry = 0;
    // given up at once: the gateway refused the credentials
    bool refused = false;
    // the next attempt waits for a network
    bool offline = false;
    // why the last attempt failed, for people
    QString why;

    // on its way back up: not a failure to count yet
    bool retrying() const { return phase == Phase::Waiting || phase == Phase::Trying; }
};

struct ConnectionRow
{
    // the profile's, empty for a VPN no profile accounts for
    QString id;
    QString name;
    // "openvpn", "forti", "ipsec" or "cisco"
    QString kind;
    // for people
    QString stack;
    // the tunnel's interface, when known
    QString iface;
    bool primary = false;
    // connected by something other than TunnelDeck
    bool external = false;

    // a connection of TunnelDeck's service, in any state
    bool managed = false;
    // its state: "starting", "connecting", "connected", "reconnecting",
    // "needs_code", "disconnecting", "failed" or "expired"
    QString session;
    // the step while connecting; the reason while reconnecting or once failed
    QString detail;
    // while it needs a one-time code: until when, in seconds since the epoch
    qint64 codeUntil = 0;
    // and what kind of code: "totp" for an authenticator app's, else any
    QString codeKind;
    // the gateway's own request for it, when it made one
    QString codePrompt;
    // when its state last changed, in seconds since the epoch
    qint64 since = 0;
    // installed through the tunnel
    QStringList routes;
    // the domains its DNS answers for
    QStringList dnsDomains;
    // what the server offered, of which only the profile's own is taken
    QStringList offeredRoutes;
    QStringList offeredDns;
    QStringList offeredDomains;
    // the server wanted all the traffic: never followed
    bool offeredEverything = false;
    // directives left out of its configuration file
    QStringList dropped;
    // up only to see what the server offers: nothing applied
    bool discovery = false;
    // what could not be put in place, for people
    QStringList warnings;
    // its credentials are being read, or its sign-in is under way, before
    // the service has it
    bool pending = false;
    // what is under way then, for people; empty while the credentials are
    // read
    QString pendingText;
    // the number to type on the phone, while a sign-in waits for it
    QString approveNumber;
    // the sign-in waits for the user: on the phone or on its page
    bool pendingNeedsUser = false;
    // failed because the gateway refused the credentials: not worth trying
    // again as it is
    bool refused = false;
    // its hours, and what keeping it up in them is doing
    KeepUpInfo keepUp;

    bool connected() const { return external || session == u"connected"; }
    // over, and listed only to say why; an expired one too
    bool failed() const { return session == u"failed" || expired(); }
    // the gateway no longer takes the session a sign-in got: signing in
    // again brings it back
    bool expired() const { return session == u"expired"; }
    bool needsCode() const { return session == u"needs_code"; }
    // on its way up or down
    bool busy() const { return managed && !connected() && !failed(); }
    // TunnelDeck can connect it: one of its profiles, of a stack it knows
    bool connectable() const
    {
        const bool known = kind == u"openvpn" || kind == u"forti" || kind == u"ipsec" || kind == u"cisco"
            || kind == u"sonicwall";
        return !id.isEmpty() && known && !external && !pending && (!managed || failed());
    }
};

// What is under way for a connection before the service has it.
struct Pending
{
    // for people; empty while the credentials are read
    QString text;
    // to type on the phone
    QString number;
    // waiting for the user
    bool needsUser = false;
};

struct Leftover
{
    QString text;
    bool blocking = false;
    // TunnelDeck may take it away (the audit's "remedy")
    bool removable = false;
};

// Where this copy stands with its license (docs/licensing.md): the
// "license" of td_state_json().
struct LicenseInfo
{
    enum class State {
        Unknown,   // not said
        SelfBuilt, // compiled with licensing turned off
        Trial,     // in its evaluation, until `until`
        Licensed,  // a license covers this version
        Grace,     // a license that does not cover it: new connections until `until`
        Required,  // no new connections
    };
    State state = State::Unknown;
    // the last day of the evaluation or of the thirty days
    QDate until;
    int daysLeft = 0;
    // Required because this version came out after the license's updates
    // ended, not because the evaluation is over
    bool notCovered = false;

    // the license in use, if any
    bool has = false;
    bool organization = false;
    QString id;
    QString name;
    QString email;
    QString org;
    int seats = 0;
    QDate updatesUntil;
    bool updatesEnded = false;
    // whether it covers this version
    bool covers = false;
    // installed for the whole computer, by an organization
    bool system = false;

    // a license file that could not be used, and why
    QString problem;
    QString buyUrl;

    static LicenseInfo fromJson(const QJsonObject &o);
    bool allowsNewConnections() const { return state != State::Required; }
};

// What the tray menu and the main window show, read from the JSON of
// td_state_json().
struct AppState
{
    ServiceState service;
    LicenseInfo license;
    // the primary first, then by name
    QList<ConnectionRow> profiles;
    // running VPNs that no profile accounts for
    QList<ConnectionRow> unmatched;
    QList<Leftover> leftovers;
    // what could not be read; the rest is still valid
    QStringList problems;

    static std::optional<AppState> fromJson(const QByteArray &json);

    // marks the connections on their way to the service, with what is
    // under way for each
    void markPending(const QHash<QString, Pending> &pending);

    // the profile's connection, if any
    const ConnectionRow *find(const QString &id) const;

    // how many are up, the primary's included
    int connectedCount() const;
    // a connection on its way up or down
    bool anyBusy() const;
    // whether something needs the user's attention
    bool needsAttention() const;
    // how many wait for the user: a code, an approval
    int waitingForUser() const;
    // how many failed or expired
    int failedCount() const;
};
