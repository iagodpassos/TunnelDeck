#pragma once

#include <QObject>
#include <QStringList>
#include <QUrl>

class QWidget;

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
    // the window stays out of sight until present(), or until the page
    // shows an error; the page still loads and is filled in
    bool hidden = false;
    // only for tests: loaded in place of loginUrl, with it as the base URL
    QString testHtml;
};

// The window where the user signs in to the identity provider. It fills
// the page in when it can (app/saml/autofill.js) and catches the token the
// gateway sets at the end.
//
// The browser is the system's: WebKit on macOS, Qt WebEngine on Linux.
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
    // succeeded(), failed() or closed().
    virtual void start(SamlRequest request) = 0;
    // Shows the window in front of the other apps'; hosted, asks for it
    // through presentRequested() instead.
    virtual void present() = 0;
    // Closes the window; nothing is emitted.
    virtual void cancel() = 0;

    // Hosted, the page is shown in the app's window, through view(), and
    // never in a window of its own. Set before start().
    void setHosted(bool hosted) { m_hosted = hosted; }
    bool isHosted() const { return m_hosted; }
    // The page, moved out of its window into a widget the caller places;
    // null before start(). It goes with the login: cancel() deletes it.
    virtual QWidget *view() = 0;

    // The script that fills in the page, from the resources.
    static QString autofillScript();
    // The window's title, and the line above the page at each stage.
    static QString windowTitle(const QString &name);
    static QString statusText(Stage stage, const QString &detail);

signals:
    void stageChanged(SamlBrowser::Stage stage, const QString &detail);
    // the caller wipes the token once it is used
    void succeeded(const QByteArray &token);
    void failed(const QString &reason);
    // the user closed the window: the login is given up
    void closed();
    // hosted, the user is needed: view() wants showing
    void presentRequested();

protected:
    using QObject::QObject;

private:
    bool m_hosted = false;
};
