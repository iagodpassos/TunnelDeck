#pragma once

#include <QJsonObject>
#include <QObject>

#include <functional>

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
    virtual QJsonObject installLicense(const QString &text);
    virtual QJsonObject removeLicense();

signals:
    void checked(int token, const QJsonObject &result);
    void toolsRead(const QJsonObject &result);
    // "removed" and "failed", lists for people
    void cleaned(const QJsonObject &result);
    void secretsSaved(int token, const QJsonObject &result);
    void vaultDone(int token, const QJsonObject &result);
    // profiles.json was written
    void changed();
    // a license was installed or removed: the state is worth reading again
    void licenseChanged();

private:
    void runAsync(std::function<char *()> call, std::function<void(const QJsonObject &)> done);
};
