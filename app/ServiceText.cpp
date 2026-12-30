#include "ServiceText.h"

#include <QCoreApplication>
#include <QHash>
#include <QList>
#include <QRegularExpression>

using namespace Qt::StringLiterals;

namespace {

// As the Rust code writes them, `{}` turned into %1, %2... in order. The
// more specific first: the first that matches wins.
const char *const Texts[] = {
    // the service's sessions
    QT_TRANSLATE_NOOP("ServiceText", "the server refused the username or password"),
    QT_TRANSLATE_NOOP("ServiceText", "the server asks for a username and password, and none came"),
    QT_TRANSLATE_NOOP("ServiceText", "the server asks for a one-time code, which TunnelDeck does not answer for OpenVPN yet"),
    QT_TRANSLATE_NOOP("ServiceText", "the username or password has a line break"),
    QT_TRANSLATE_NOOP("ServiceText", "a credential with a line break or NUL cannot be sent"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway refused the username, password or code"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway ended the login: check the username, password and pre-shared key"),
    QT_TRANSLATE_NOOP("ServiceText", "the pre-shared key is not the gateway's"),
    QT_TRANSLATE_NOOP("ServiceText", "logged in, but the gateway gave no tunnel: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway did not finish the login in time"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway did not answer"),
    QT_TRANSLATE_NOOP("ServiceText", "neither gateway answered"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway stopped answering after the username: is the account allowed on this VPN?"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway ended the session"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway no longer takes the session: sign in again"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway refused the session: sign in again"),
    QT_TRANSLATE_NOOP("ServiceText", "the login reached the gateway's time limit: sign in again"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway refused the session: connect again"),
    QT_TRANSLATE_NOOP("ServiceText", "the login reached the gateway's time limit: connect again"),
    QT_TRANSLATE_NOOP("ServiceText", "cannot reach %1: %2"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway's certificate could not be read"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway keeps asking for a client certificate"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway's certificate is not trusted: if this is the right gateway, put %1 in the item's trusted_cert field"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway's certificate is not trusted"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway refused the login: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "no authenticator app is bound to this user yet: sign in to the gateway's portal once to bind one"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway no longer takes the session: connect again"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway logged in but gave no tunnel: is the SSL VPN allowed for this user?"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway asks for a second factor TunnelDeck does not know (%1)"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway did not open the tunnel: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway closed the tunnel"),
    QT_TRANSLATE_NOOP("ServiceText", "pppd ended: the link did not come up, or dropped"),
    QT_TRANSLATE_NOOP("ServiceText", "could not tell the SonicWall tunnel where to connect"),
    QT_TRANSLATE_NOOP("ServiceText", "could not give the SonicWall tunnel the code"),
    QT_TRANSLATE_NOOP("ServiceText", "the SonicWall tunnel ended"),
    QT_TRANSLATE_NOOP("ServiceText", "the code came too late: charon gave up on the login"),
    QT_TRANSLATE_NOOP("ServiceText", "no code came in time"),
    QT_TRANSLATE_NOOP("ServiceText", "the gateway asks for a one-time code (%1), which this strongSwan cannot pass on: it needs a build with the code patch"),
    QT_TRANSLATE_NOOP("ServiceText", "a code is already on its way"),
    QT_TRANSLATE_NOOP("ServiceText", "the tunnel went down and did not come back"),
    QT_TRANSLATE_NOOP("ServiceText", "the tunnel went down"),
    QT_TRANSLATE_NOOP("ServiceText", "the route did not come back"),
    QT_TRANSLATE_NOOP("ServiceText", "lost the connection to the gateway"),
    QT_TRANSLATE_NOOP("ServiceText", "connection lost"),
    QT_TRANSLATE_NOOP("ServiceText", "connected, but the tunnel's interface could not be found"),
    QT_TRANSLATE_NOOP("ServiceText", "openconnect gave no interface or address for the tunnel"),
    QT_TRANSLATE_NOOP("ServiceText", "the service restarted while it was connecting: connect again"),
    QT_TRANSLATE_NOOP("ServiceText", "openvpn asked for the password again after the service restarted: connect again"),
    QT_TRANSLATE_NOOP("ServiceText", "openvpn stopped: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "lost contact with openvpn"),
    QT_TRANSLATE_NOOP("ServiceText", "lost track of charon"),
    QT_TRANSLATE_NOOP("ServiceText", "lost track of what %1 prints"),
    QT_TRANSLATE_NOOP("ServiceText", "could not give openconnect the session"),
    QT_TRANSLATE_NOOP("ServiceText", "could not give openconnect the password"),
    QT_TRANSLATE_NOOP("ServiceText", "could not give openconnect the code"),
    QT_TRANSLATE_NOOP("ServiceText", "could not give charon the code: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "charon refused a secret: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "charon refused the connection: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "charon would not start the connection: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "another charon is running (pid %1), perhaps strongSwan started by a script: stop it first"),
    QT_TRANSLATE_NOOP("ServiceText", "another openconnect is running (pid %1), perhaps started by a script: stop it first"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 is connected over IPsec under a name this connection would take too: one of the two at a time"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 is connected over IPsec with the same identity and another pre-shared key: one of the two at a time"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 is connected over IPsec with the same user name and another password: one of the two at a time"),
    QT_TRANSLATE_NOOP("ServiceText", "cannot give the tunnel its address: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "at most %1 connections at once"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 is already connected or busy"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 is not waiting for a code"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 is not connected"),
    QT_TRANSLATE_NOOP("ServiceText", "cannot configure %1: %2"),
    QT_TRANSLATE_NOOP("ServiceText", "cannot read the routing table: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "cannot start %1: %2"),
    QT_TRANSLATE_NOOP("ServiceText", "no answer in %1 s"),
    QT_TRANSLATE_NOOP("ServiceText", "no reason given"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 stopped with status %2"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 ended at once"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 was killed"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 stopped"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 ended"),
    // what a connection could not put in place
    QT_TRANSLATE_NOOP("ServiceText", "no DNS server for the tunnel's domains: their names will not resolve"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 already goes through %2, and stays there"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 could not be kept local: no gateway"),
    QT_TRANSLATE_NOOP("ServiceText", "the server offered no network: nothing goes through the tunnel"),
    QT_TRANSLATE_NOOP("ServiceText", "%1, which the server offered, is too broad and was left out"),
    QT_TRANSLATE_NOOP("ServiceText", "the server offered more than %1 networks: %2 were left out"),
    QT_TRANSLATE_NOOP("ServiceText",
                      "the server's address is not known, so not all the traffic goes through the tunnel"),
    QT_TRANSLATE_NOOP("ServiceText", "the server offered DNS servers for no domain in particular: they are not used"),
    // what dead tunnels left behind
    QT_TRANSLATE_NOOP("ServiceText", "a resolver is bound to %1, which is gone"),
    QT_TRANSLATE_NOOP("ServiceText", "session file of %1 points to %2, which is gone"),
    QT_TRANSLATE_NOOP("ServiceText", "a nameserver was prepended to resolv.conf"),
    QT_TRANSLATE_NOOP("ServiceText", "orphan pppd: %1 running for %2 openfortivpn"),
    QT_TRANSLATE_NOOP("ServiceText", "temporary configuration with a password: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "DNS entry %1 belongs to %2, which is gone"),
    QT_TRANSLATE_NOOP("ServiceText", "DNS entry %1 has no tunnel"),
    QT_TRANSLATE_NOOP("ServiceText", "VPN nameserver %1 (%2) leaked into DNS entry %3"),
    QT_TRANSLATE_NOOP("ServiceText", "DNS entry %1"),
    // the programs the service runs
    QT_TRANSLATE_NOOP("ServiceText", "%1 changed since it was trusted"),
    QT_TRANSLATE_NOOP("ServiceText", "%1; if you updated it, click Update… in TunnelDeck to trust it again"),
    QT_TRANSLATE_NOOP("ServiceText", "%1; click Install Again… in TunnelDeck's diagnostics to copy it again"),
    QT_TRANSLATE_NOOP("ServiceText",
                      "%1 was not found when the service was installed: install it, then click Update… in TunnelDeck"),
    QT_TRANSLATE_NOOP("ServiceText", "%1: it changed since it was found"),
    QT_TRANSLATE_NOOP("ServiceText", "the service gave an unexpected answer"),
    // what this system does not do yet (Linux, before its turn)
    QT_TRANSLATE_NOOP("ServiceText", "%1 is not supported on this system yet"),
    QT_TRANSLATE_NOOP("ServiceText", "reading the routing table"),
    QT_TRANSLATE_NOOP("ServiceText", "reading the DNS configuration"),
    QT_TRANSLATE_NOOP("ServiceText", "changing routes and DNS"),
    QT_TRANSLATE_NOOP("ServiceText", "configuring a tunnel's interface"),
    // the app's side: the credentials and the service
    QT_TRANSLATE_NOOP("ServiceText", "%1 reads its credentials from 1Password, which is turned off in TunnelDeck's settings"),
    QT_TRANSLATE_NOOP("ServiceText", "the passwords file is locked: its master password is needed"),
    QT_TRANSLATE_NOOP("ServiceText", "there is no passwords file yet: choose its master password first"),
    QT_TRANSLATE_NOOP("ServiceText", "the master password is not the right one"),
    QT_TRANSLATE_NOOP("ServiceText", "the master password needs at least %1 characters"),
    QT_TRANSLATE_NOOP("ServiceText", "the passwords file: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "it is damaged"),
    QT_TRANSLATE_NOOP("ServiceText", "it exists already"),
    QT_TRANSLATE_NOOP("ServiceText", "the keyring (GNOME Keyring or KWallet): %1"),
    QT_TRANSLATE_NOOP("ServiceText", "it was not unlocked"),
    QT_TRANSLATE_NOOP("ServiceText", "it is locked"),
    QT_TRANSLATE_NOOP("ServiceText", "none is running in this session"),
    QT_TRANSLATE_NOOP("ServiceText", "it has no default collection"),
    QT_TRANSLATE_NOOP("ServiceText", "this system has no keychain TunnelDeck can use"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 is not filled in for this connection"),
    QT_TRANSLATE_NOOP("ServiceText", "its credentials are not kept on this computer"),
    QT_TRANSLATE_NOOP("ServiceText", "the 1Password CLI (op) was not found"),
    QT_TRANSLATE_NOOP("ServiceText", "running op: %1"),
    // the OpenVPN configuration attached to an item
    QT_TRANSLATE_NOOP("ServiceText", "the item has no OpenVPN configuration attached: store one from the connection's settings"),
    QT_TRANSLATE_NOOP("ServiceText", "the item has more than one OpenVPN configuration attached (%1): leave only one"),
    QT_TRANSLATE_NOOP("ServiceText", "the configuration attached to the item (%1) is larger than %2 KiB"),
    QT_TRANSLATE_NOOP("ServiceText", "the configuration attached to the item (%1) cannot be told apart by 1Password"),
    QT_TRANSLATE_NOOP("ServiceText", "%1 does not read its credentials from 1Password, or is not an OpenVPN connection"),
    QT_TRANSLATE_NOOP("ServiceText", "the configuration names files that are not in its folder (%1): put them beside it"),
    QT_TRANSLATE_NOOP("ServiceText", "1Password took the configuration, and the item now shows something else: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "the file is larger than %1 KiB"),
    QT_TRANSLATE_NOOP("ServiceText", "the file is not text"),
    QT_TRANSLATE_NOOP("ServiceText", "the item has no %1 field"),
    QT_TRANSLATE_NOOP("ServiceText", "the item's %1 field: %2"),
    QT_TRANSLATE_NOOP("ServiceText", "the service is not running: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "the service refused: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "talking to the service: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "unexpected answer from the service"),
    QT_TRANSLATE_NOOP("ServiceText", "the installed service (%1) is another version: update it"),
    QT_TRANSLATE_NOOP("ServiceText", "this copy of TunnelDeck is not registered with the service: update it"),
    // the license
    QT_TRANSLATE_NOOP("ServiceText", "the %1-day evaluation of TunnelDeck is over: a license is needed to connect"),
    QT_TRANSLATE_NOOP("ServiceText", "this version of TunnelDeck came out after the license's updates ended (%1): renew the license, or go back to a version from before then"),
    QT_TRANSLATE_NOOP("ServiceText", "this is not a TunnelDeck license"),
    QT_TRANSLATE_NOOP("ServiceText", "the license is damaged"),
    QT_TRANSLATE_NOOP("ServiceText", "the license does not match its signature: it was changed or is damaged"),
    QT_TRANSLATE_NOOP("ServiceText", "the license was signed with a key this version of TunnelDeck does not know (%1)"),
    QT_TRANSLATE_NOOP("ServiceText", "the license is of a newer kind: update TunnelDeck to use it"),
    QT_TRANSLATE_NOOP("ServiceText", "the license's %1 is not valid"),
    // what in it
    QT_TRANSLATE_NOOP("ServiceText", "key id"),
    QT_TRANSLATE_NOOP("ServiceText", "number"),
    QT_TRANSLATE_NOOP("ServiceText", "name"),
    QT_TRANSLATE_NOOP("ServiceText", "e-mail"),
    QT_TRANSLATE_NOOP("ServiceText", "organization"),
    QT_TRANSLATE_NOOP("ServiceText", "number of seats"),
    QT_TRANSLATE_NOOP("ServiceText", "issue date"),
    QT_TRANSLATE_NOOP("ServiceText", "end of updates"),
    QT_TRANSLATE_NOOP("ServiceText", "this copy of TunnelDeck was compiled with licensing turned off: it needs no license"),
    QT_TRANSLATE_NOOP("ServiceText", "could not save the license: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "could not remove the license: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "could not read %1: %2"),
    // a newer version
    QT_TRANSLATE_NOOP("ServiceText", "asking GitHub for the latest version: %1"),
    QT_TRANSLATE_NOOP("ServiceText", "GitHub's answer has no version in it"),
};

struct Pattern
{
    QRegularExpression re;
    const char *source;
};

const QList<Pattern> &patterns()
{
    static const QList<Pattern> all = [] {
        QList<Pattern> out;
        static const QRegularExpression slot(uR"(\\%(\d))"_s);
        for (const char *t : Texts) {
            QString re = QRegularExpression::escape(QString::fromUtf8(t));
            re.replace(slot, u"(.+?)"_s);
            out.append({QRegularExpression(u'^' + re + u'$', QRegularExpression::DotMatchesEverythingOption), t});
        }
        return out;
    }();
    return all;
}

QString fill(const QString &text, const QStringList &args)
{
    switch (args.size()) {
    case 0:
        return text;
    case 1:
        return text.arg(args[0]);
    case 2:
        return text.arg(args[0], args[1]);
    default:
        return text.arg(args[0], args[1], args[2]);
    }
}

} // namespace

QString ServiceText::translate(const QString &text)
{
    if (text.isEmpty())
        return text;
    for (const Pattern &p : patterns()) {
        const QRegularExpressionMatch m = p.re.match(text);
        if (!m.hasMatch())
            continue;
        QStringList args;
        for (int i = 1; i <= m.lastCapturedIndex(); ++i)
            // what is filled in can be a message of its own
            args.append(translate(m.captured(i)));
        return fill(QCoreApplication::translate("ServiceText", p.source), args);
    }
    return text;
}

ServiceText::Vault ServiceText::vault(const QString &error)
{
    // as the library words them, whatever came before
    if (error.contains(u"the passwords file is locked: its master password is needed"))
        return Vault::Locked;
    if (error.contains(u"there is no passwords file yet: choose its master password first"))
        return Vault::Missing;
    return Vault::Fine;
}

QString ServiceText::step(const QString &step)
{
    static const QHash<QString, const char *> steps{
        {u"CONNECTING"_s, QT_TRANSLATE_NOOP("ServiceText", "reaching the server")},
        {u"CONNECT"_s, QT_TRANSLATE_NOOP("ServiceText", "reaching the server")},
        {u"TCP_CONNECT"_s, QT_TRANSLATE_NOOP("ServiceText", "reaching the server")},
        {u"RESOLVE"_s, QT_TRANSLATE_NOOP("ServiceText", "looking up the server")},
        {u"WAIT"_s, QT_TRANSLATE_NOOP("ServiceText", "waiting for the server")},
        {u"QUEUE"_s, QT_TRANSLATE_NOOP("ServiceText", "waiting for another IPsec sign-in to finish")},
        {u"AUTH"_s, QT_TRANSLATE_NOOP("ServiceText", "signing in")},
        {u"AUTH_PENDING"_s, QT_TRANSLATE_NOOP("ServiceText", "waiting for the sign-in")},
        {u"GET_CONFIG"_s, QT_TRANSLATE_NOOP("ServiceText", "getting the settings")},
        {u"ASSIGN_IP"_s, QT_TRANSLATE_NOOP("ServiceText", "setting up the interface")},
        {u"ADD_ROUTES"_s, QT_TRANSLATE_NOOP("ServiceText", "adding the routes")},
    };
    if (const auto it = steps.constFind(step.toUpper()); it != steps.constEnd())
        return QCoreApplication::translate("ServiceText", *it);
    QString words = step.toLower();
    words.replace(u'_', u' ');
    return words;
}
