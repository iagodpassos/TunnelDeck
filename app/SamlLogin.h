#pragma once

#include "SamlBrowser.h"

#include <QObject>
#include <QStringList>
#include <QThreadPool>

struct TdSamlLogin;

struct SamlResult
{
    bool ok = false;
    // the profile's
    QString name;
    QString error;
    // the gateway to connect to and its certificate
    QString host;
    QString fingerprint;
    // the session, for openconnect --cookie-on-stdin
    QString file;
    // what the gateway said, if anything
    QString message;
};

// Signs in to a Cisco profile in the app's browser and saves the session
// for openconnect: the proof of the login before TunnelDeck connects by
// itself.
//
// The session file is deleted after a few minutes, and when the app quits.
class SamlLogin : public QObject
{
    Q_OBJECT

public:
    explicit SamlLogin(QObject *parent = nullptr);
    ~SamlLogin() override;

    static bool isAvailable() { return SamlBrowser::isSupported(); }
    bool isBusy() const { return m_busy; }

    // Ignored while a login is under way.
    void start(const QString &profileId);

    // How long the session file is kept.
    static constexpr int KeepMinutes = 10;

signals:
    void stageChanged(SamlBrowser::Stage stage, const QString &detail);
    void finished(const SamlResult &result);

private:
    void begun(const QByteArray &json, TdSamlLogin *login);
    void tokenReceived(QByteArray token);
    void ended(const QByteArray &json);
    void fail(const QString &error);

    QThreadPool m_pool;
    SamlBrowser *m_browser = nullptr;
    TdSamlLogin *m_login = nullptr;
    QString m_name;
    QStringList m_files;
    bool m_busy = false;
    bool m_closing = false;
};
