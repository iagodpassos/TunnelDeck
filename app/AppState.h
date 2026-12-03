#pragma once

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

#include <optional>

struct ServiceState
{
    enum class Kind { Running, NotRunning, Outdated, Unauthorized, Failed };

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

    bool primaryConnected() const;
    // connections besides the primary
    int othersConnected() const;
    // whether something needs the user's attention
    bool needsAttention() const;
};
