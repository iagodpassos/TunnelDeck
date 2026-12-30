#include "SettingsStore.h"

#include "tunneldeck.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QPointer>

#include <thread>

using namespace Qt::StringLiterals;

namespace {

QJsonObject take(char *raw)
{
    const QByteArray json(raw);
    td_string_free(raw);
    const QJsonObject out = QJsonDocument::fromJson(json).object();
    if (out.isEmpty())
        return {{u"ok"_s, false}, {u"error"_s, u"no answer"_s}};
    return out;
}

QByteArray compact(const QJsonObject &object)
{
    return QJsonDocument(object).toJson(QJsonDocument::Compact);
}

} // namespace

QJsonObject SettingsStore::load()
{
    return take(td_settings_json());
}

QJsonObject SettingsStore::putProfile(const QJsonObject &profile, const QString &replacing)
{
    const QByteArray json = compact(profile);
    const QByteArray id = replacing.toUtf8();
    QJsonObject out = take(td_profile_put(json.constData(), replacing.isEmpty() ? nullptr : id.constData()));
    if (out[u"ok"_s].toBool())
        emit changed();
    return out;
}

QJsonObject SettingsStore::removeProfile(const QString &id)
{
    const QByteArray raw = id.toUtf8();
    QJsonObject out = take(td_profile_remove(raw.constData()));
    if (out[u"ok"_s].toBool())
        emit changed();
    return out;
}

QJsonObject SettingsStore::inspectOvpn(const QString &path)
{
    const QByteArray raw = path.toUtf8();
    return take(td_ovpn_inspect(raw.constData()));
}

QJsonObject SettingsStore::adoptOvpn(const QString &path)
{
    const QByteArray raw = path.toUtf8();
    return take(td_ovpn_adopt(raw.constData()));
}

QJsonObject SettingsStore::putSettings(const QJsonObject &settings)
{
    const QByteArray json = compact(settings);
    QJsonObject out = take(td_settings_put(json.constData()));
    if (out[u"ok"_s].toBool())
        emit changed();
    return out;
}

QJsonObject SettingsStore::installLicense(const QString &text)
{
    const QByteArray raw = text.toUtf8();
    QJsonObject out = take(td_license_install(raw.constData()));
    if (out[u"ok"_s].toBool())
        emit licenseChanged();
    return out;
}

QJsonObject SettingsStore::removeLicense()
{
    QJsonObject out = take(td_license_remove());
    if (out[u"ok"_s].toBool())
        emit licenseChanged();
    return out;
}

void SettingsStore::check(int token, const QJsonObject &profile)
{
    const QByteArray json = compact(profile);
    runAsync([json] { return td_profile_check(json.constData()); },
             [this, token](const QJsonObject &result) { emit checked(token, result); });
}

void SettingsStore::storeOvpn(int token, const QJsonObject &profile, const QString &path)
{
    const QByteArray json = compact(profile);
    const QByteArray raw = path.toUtf8();
    runAsync([json, raw] { return td_ovpn_store(json.constData(), raw.constData()); },
             [this, token](const QJsonObject &result) { emit ovpnStored(token, result); });
}

void SettingsStore::readTools()
{
    runAsync([] { return td_tools_json(); }, [this](const QJsonObject &result) { emit toolsRead(result); });
}

void SettingsStore::clean()
{
    runAsync([] { return td_clean(); }, [this](const QJsonObject &result) { emit cleaned(result); });
}

void SettingsStore::readHistory(int token, qint64 from, qint64 to)
{
    runAsync([from, to] { return td_history(quint64(qMax<qint64>(0, from)), quint64(qMax<qint64>(0, to))); },
             [this, token](const QJsonObject &result) { emit historyRead(token, result); });
}

void SettingsStore::setHistory(std::optional<bool> enabled, std::optional<int> keepMonths)
{
    const int on = enabled ? int(*enabled) : -1;
    const int keep = keepMonths.value_or(-1);
    const bool changes = enabled || keepMonths;
    runAsync([on, keep] { return td_history_settings(on, keep); }, [this, changes](const QJsonObject &result) {
        emit historySet(result);
        if (changes && result[u"ok"_s].toBool())
            emit historyChanged();
    });
}

void SettingsStore::clearHistory()
{
    runAsync([] { return td_history_clear(); }, [this](const QJsonObject &result) {
        emit historyCleared(result);
        if (result[u"ok"_s].toBool())
            emit historyChanged();
    });
}

void SettingsStore::putSecrets(int token, const QString &id, const QJsonObject &secrets)
{
    const QByteArray rawId = id.toUtf8();
    runAsync(
        [rawId, json = compact(secrets)]() mutable {
            char *out = td_profile_secrets_put(rawId.constData(), json.constData());
            json.fill('\0');
            return out;
        },
        [this, token](const QJsonObject &result) {
            if (result[u"ok"_s].toBool())
                emit changed();
            emit secretsSaved(token, result);
        });
}

void SettingsStore::vault(int token, VaultAction action, const QString &password)
{
    runAsync(
        [action, raw = password.toUtf8()]() mutable {
            char *out = nullptr;
            switch (action) {
            case VaultAction::Create:
                out = td_vault_create(raw.constData());
                break;
            case VaultAction::Unlock:
                out = td_vault_unlock(raw.constData());
                break;
            case VaultAction::Change:
                out = td_vault_change(raw.constData());
                break;
            case VaultAction::Lock:
                out = td_vault_lock();
                break;
            }
            raw.fill('\0');
            return out;
        },
        [this, token](const QJsonObject &result) {
            // what the settings show of it changed
            if (result[u"ok"_s].toBool())
                emit changed();
            emit vaultDone(token, result);
        });
}

void SettingsStore::runAsync(std::function<char *()> call, std::function<void(const QJsonObject &)> done)
{
    // 1Password may wait minutes for an approval: not something quitting
    // has to wait for
    std::thread([guard = QPointer(this), call = std::move(call), done = std::move(done)] {
        const QJsonObject result = take(call());
        QMetaObject::invokeMethod(
            qApp, [guard, done, result] { if (guard) done(result); }, Qt::QueuedConnection);
    }).detach();
}
