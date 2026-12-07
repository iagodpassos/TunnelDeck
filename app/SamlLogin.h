#pragma once

#include "SamlBrowser.h"

#include <QObject>
#include <QThreadPool>
#include <QTimer>

struct TdSamlLogin;

struct SamlResult
{
    QString id;
    // the profile's
    QString name;
    // empty when the service took the connection, or when the user closed
    // the window
    QString error;
    // what the gateway said, if anything
    QString message;
};

// Connects a Cisco profile: signs in in the app's browser, then hands the
// session to the service.
//
// The window stays out of sight while the page is filled in for the user.
// It shows when the user is needed: an error on the page, a number to type
// on the phone, or nothing moving for a while when no approval is awaited.
class SamlLogin : public QObject
{
    Q_OBJECT

public:
    explicit SamlLogin(QObject *parent = nullptr);
    ~SamlLogin() override;

    static bool isAvailable() { return SamlBrowser::isSupported(); }
    bool isBusy() const { return m_busy; }

    // False while another login is under way.
    bool start(const QString &profileId);

    // The page goes in the app's window, through view(), instead of a
    // window of its own. Set before start().
    void setHosted(bool hosted) { m_hosted = hosted; }
    // the login's page, for the app's window; null while there is none
    QWidget *view() const;

    // Where a login stands, for the connection's row.
    static QString stageText(SamlBrowser::Stage stage, const QString &detail);

    // How long the window stays out of sight while nothing moves.
    static constexpr int PatienceSeconds = 15;

public slots:
    // Shows the login's window, if it has one yet.
    void present();
    // Gives the login up, as closing its window would.
    void cancel();

signals:
    // `number` is to be typed on the phone; `needsUser` when the sign-in
    // waits for the user, there or on its page
    void stageChanged(const QString &profileId, const QString &text, const QString &number, bool needsUser);
    void finished(const SamlResult &result);
    // hosted, the user is needed: view() wants showing at that connection
    void viewRequested(const QString &profileId);

private:
    void begun(const QByteArray &json, TdSamlLogin *login);
    void stage(SamlBrowser::Stage stage, const QString &detail);
    void stuck();
    void tokenReceived(QByteArray token);
    void ended(const QByteArray &json);
    void fail(const QString &error);
    // ends the login and reports it
    void done(const QString &error, const QString &message = {});

    QThreadPool m_pool;
    SamlBrowser *m_browser = nullptr;
    TdSamlLogin *m_login = nullptr;
    QString m_id;
    QString m_name;
    QTimer m_patience;
    SamlBrowser::Stage m_stage = SamlBrowser::Stage::Loading;
    QString m_detail;
    bool m_busy = false;
    bool m_closing = false;
    bool m_hosted = false;
};
