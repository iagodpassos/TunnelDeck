#pragma once

#include <QByteArray>
#include <QHash>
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
        const bool known = kind == u"openvpn" || kind == u"forti" || kind == u"ipsec" || kind == u"cisco";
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
};

// What the tray menu and the main window show, read from the JSON of
// td_state_json().
struct AppState
{
    ServiceState service;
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
