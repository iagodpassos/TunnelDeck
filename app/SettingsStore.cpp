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

QJsonObject SettingsStore::putSettings(const QJsonObject &settings)
{
    const QByteArray json = compact(settings);
    QJsonObject out = take(td_settings_put(json.constData()));
    if (out[u"ok"_s].toBool())
        emit changed();
    return out;
}

void SettingsStore::check(int token, const QJsonObject &profile)
{
    const QByteArray json = compact(profile);
    runAsync([json] { return td_profile_check(json.constData()); },
             [this, token](const QJsonObject &result) { emit checked(token, result); });
}

void SettingsStore::readTools()
{
    runAsync([] { return td_tools_json(); }, [this](const QJsonObject &result) { emit toolsRead(result); });
}

void SettingsStore::clean()
{
    runAsync([] { return td_clean(); }, [this](const QJsonObject &result) { emit cleaned(result); });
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
