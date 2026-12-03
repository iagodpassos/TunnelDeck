#pragma once

#include <QObject>
#include <QStringList>
#include <QUrl>

// What a SAML login needs from the browser, as the gateway described it.
struct SamlRequest
{
    // shown in the window's title
    QString name;
    // keeps the identity provider's cookies ("stay signed in", "don't ask
    // again") from one login to the next; empty forgets them at the end
    QString storeId;
    QUrl loginUrl;
    // reaching it means the login is over
    QUrl finalUrl;
    // the cookie the gateway sets with the token, or with an error
    QString tokenCookie;
    QString errorCookie;
    // where the page may be filled in for the user
    QStringList idpHosts;
    // empty keeps the browser's own
    QString userAgent;
    QString username;
    // wiped by start()
    QString password;
    // shown above the page until something more pressing replaces it
    QString notice;
    // only for tests: loaded in place of loginUrl, with it as the base URL
    QString testHtml;
};

// The window where the user signs in to the identity provider. It fills
// the page in when it can (app/saml/autofill.js) and catches the token the
// gateway sets at the end.
//
// The browser is the system's: WebKit on macOS. Linux will use Qt WebEngine.
class SamlBrowser : public QObject
{
    Q_OBJECT

public:
    enum class Stage {
        // the page is loading
        Loading,
        // the page is being filled in
        SigningIn,
        // the user has to approve the sign-in on their phone
        Approve,
        // the page showed an error: it is no longer filled in
        Stopped,
    };
    Q_ENUM(Stage)

    // Whether this system has a browser for it yet.
    static bool isSupported();
    // Null where it has none.
    static SamlBrowser *create(QObject *parent = nullptr);

    // Opens the window and starts the login. Reports once, through
    // succeeded() or failed().
    virtual void start(SamlRequest request) = 0;
    // Closes the window; failed() is not emitted.
    virtual void cancel() = 0;

    // The script that fills in the page, from the resources.
    static QString autofillScript();

signals:
    void stageChanged(SamlBrowser::Stage stage, const QString &detail);
    // the caller wipes the token once it is used
    void succeeded(const QByteArray &token);
    void failed(const QString &reason);

protected:
    using QObject::QObject;
};
