#pragma once

#include <QJsonObject>
#include <QObject>

#include <functional>
#include <optional>

// Where the settings window reads and saves: profiles.json, through the
// Rust library, which checks everything again. Each answer is the library's
// JSON: "ok", and "error" and "field" when it refused.
//
// Saving takes a moment and is done in place; reading an item from
// 1Password, which may wait for an approval, saving a secret, which the
// keychain may ask about, the passwords file and running the tools are not.
// The tests put a store of their own in its place.
class SettingsStore : public QObject
{
    Q_OBJECT

public:
    using QObject::QObject;

    virtual QJsonObject load();
    // `replacing`: the id of the profile it takes the place of; empty for a new one
    virtual QJsonObject putProfile(const QJsonObject &profile, const QString &replacing);
    virtual QJsonObject removeProfile(const QString &id);
    virtual QJsonObject putSettings(const QJsonObject &settings);
    // An OpenVPN configuration someone was handed: what it is (its name,
    // its server, whether it asks for a user name, what is wrong with it),
    // and a copy of it, with the files beside it inline, for a profile's
    // ovpn_file. The copy goes when its profile is removed.
    virtual QJsonObject inspectOvpn(const QString &path);
    virtual QJsonObject adoptOvpn(const QString &path);
    // Attaches that configuration, with the files beside it inline, to the
    // 1Password item of `profile` (saved or not), in place of the one the
    // item had: the only thing ever written to 1Password, which may ask to
    // approve. Answered by ovpnStored(), with the same token.
    virtual void storeOvpn(int token, const QJsonObject &profile, const QString &path);
    // answered by checked(), with the same token
    virtual void check(int token, const QJsonObject &profile);
    // answered by toolsRead()
    virtual void readTools();
    // removes what TunnelDeck may of what dead sessions left; answered by cleaned()
    virtual void clean();
    // The secrets of a saved profile kept on this computer, as
    // {"password": "...", "psk": null}: a value saves it, null or "" removes
    // it. The keychain may ask first. Answered by secretsSaved(), with
    // "vault" when the passwords file needs its master password.
    virtual void putSecrets(int token, const QString &id, const QJsonObject &secrets);
    // The passwords file: Create, Unlock or Change with `password`, or Lock.
    // Argon2 takes a moment; answered by vaultDone().
    enum class VaultAction { Create, Unlock, Change, Lock };
    virtual void vault(int token, VaultAction action, const QString &password);
    // A license for this user, as pasted or read from its file, checked
    // first; or this user's removed. The answer has the license's status;
    // licenseChanged() follows when it worked.
    // The history of the connections the service keeps: those up, or tried,
    // at some point of from..=to (seconds since the epoch), and how the
    // history is set. Answered by historyRead(), with the same token.
    virtual void readHistory(int token, qint64 from, qint64 to);
    // Switches the history on or off, and sets for how many months it is
    // kept (0: for ever); what is not given stays as it is, so that with
    // neither it only reads how it stands. Answered by historySet().
    virtual void setHistory(std::optional<bool> enabled, std::optional<int> keepMonths);
    // Erases it; answered by historyCleared().
    virtual void clearHistory();
    virtual QJsonObject installLicense(const QString &text);
    virtual QJsonObject removeLicense();

signals:
    void checked(int token, const QJsonObject &result);
    void ovpnStored(int token, const QJsonObject &result);
    void toolsRead(const QJsonObject &result);
    // "removed" and "failed", lists for people
    void cleaned(const QJsonObject &result);
    void secretsSaved(int token, const QJsonObject &result);
    void vaultDone(int token, const QJsonObject &result);
    void historyRead(int token, const QJsonObject &result);
    // "enabled" and "keep_months", as they stand
    void historySet(const QJsonObject &result);
    void historyCleared(const QJsonObject &result);
    // it was switched on or off, or erased: what shows it is out of date
    void historyChanged();
    // profiles.json was written
    void changed();
    // a license was installed or removed: the state is worth reading again
    void licenseChanged();

private:
    void runAsync(std::function<char *()> call, std::function<void(const QJsonObject &)> done);
};
