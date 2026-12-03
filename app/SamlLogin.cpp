#include "SamlLogin.h"

#include "tunneldeck.h"

#include <QCoreApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTimer>

#include <chrono>
#include <utility>

using namespace Qt::StringLiterals;

namespace {

QByteArray takeString(char *raw)
{
    const QByteArray s(raw);
    td_string_free(raw);
    return s;
}

QString readError(const QJsonObject &o)
{
    const QString e = o["error"_L1].toString();
    return e.isEmpty() ? SamlLogin::tr("The login could not be started.") : e;
}

} // namespace

SamlLogin::SamlLogin(QObject *parent)
    : QObject(parent)
{
    m_pool.setMaxThreadCount(1);
}

SamlLogin::~SamlLogin()
{
    // a login handed back by the worker is let go of in begun()
    m_closing = true;
    m_pool.waitForDone();
    QCoreApplication::sendPostedEvents(this, QEvent::MetaCall);
    if (m_browser)
        m_browser->cancel();
    td_saml_cancel(m_login);
    for (const QString &file : std::as_const(m_files))
        QFile::remove(file);
}

void SamlLogin::start(const QString &profileId)
{
    if (m_busy)
        return;
    m_busy = true;
    m_name.clear();
    const QByteArray id = profileId.toUtf8();
    m_pool.start([this, id] {
        TdSamlLogin *login = nullptr;
        const QByteArray json = takeString(td_saml_begin(id.constData(), &login));
        QMetaObject::invokeMethod(this, [this, json, login] { begun(json, login); }, Qt::QueuedConnection);
    });
}

void SamlLogin::begun(const QByteArray &json, TdSamlLogin *login)
{
    if (m_closing) {
        td_saml_cancel(login);
        return;
    }
    const QJsonObject o = QJsonDocument::fromJson(json).object();
    if (!login || !o["ok"_L1].toBool()) {
        td_saml_cancel(login);
        fail(readError(o));
        return;
    }
    m_login = login;
    m_name = o["name"_L1].toString();

    m_browser = SamlBrowser::create(this);
    if (!m_browser) {
        fail(tr("This system has no browser for the login yet."));
        return;
    }
    connect(m_browser, &SamlBrowser::stageChanged, this, &SamlLogin::stageChanged);
    connect(m_browser, &SamlBrowser::succeeded, this, &SamlLogin::tokenReceived);
    connect(m_browser, &SamlBrowser::failed, this, &SamlLogin::fail);

    SamlRequest request;
    request.name = m_name;
    // a profile keeps its identity provider's cookies between logins
    request.storeId = o["id"_L1].toString();
    request.loginUrl = QUrl(o["login_url"_L1].toString());
    request.finalUrl = QUrl(o["final_url"_L1].toString());
    request.tokenCookie = o["token_cookie"_L1].toString();
    request.errorCookie = o["error_cookie"_L1].toString();
    for (const QJsonValue v : o["idp_hosts"_L1].toArray())
        request.idpHosts.append(v.toString());
    request.userAgent = o["user_agent"_L1].toString();
    request.username = o["username"_L1].toString();
    char *password = td_saml_password(m_login);
    request.password = QString::fromUtf8(password);
    td_secret_free(password);
    if (const QString problem = o["credentials_problem"_L1].toString(); !problem.isEmpty()) {
        qWarning("TunnelDeck: the login page will not be filled in: %s", qPrintable(problem));
        // the first line says it; the rest is advice for a terminal
        request.notice = tr("The account could not be read, so fill in the page yourself. %1")
                             .arg(problem.section(u'\n', 0, 0).left(200));
    }
    m_browser->start(request);
    request.password.fill(QChar(0));
}

void SamlLogin::tokenReceived(QByteArray token)
{
    m_browser->deleteLater();
    m_browser = nullptr;
    TdSamlLogin *login = std::exchange(m_login, nullptr);
    m_pool.start([this, login, token]() mutable {
        const QByteArray json = takeString(td_saml_finish(login, token.constData()));
        token.fill('\0');
        QMetaObject::invokeMethod(this, [this, json] { ended(json); }, Qt::QueuedConnection);
    });
    token.fill('\0');
}

void SamlLogin::ended(const QByteArray &json)
{
    const QJsonObject o = QJsonDocument::fromJson(json).object();
    if (m_closing) {
        // only so that the destructor deletes it
        if (const QString file = o["file"_L1].toString(); !file.isEmpty())
            m_files.append(file);
        return;
    }
    if (!o["ok"_L1].toBool()) {
        fail(readError(o));
        return;
    }
    SamlResult result;
    result.ok = true;
    result.name = m_name;
    result.host = o["host"_L1].toString();
    result.fingerprint = o["fingerprint"_L1].toString();
    result.file = o["file"_L1].toString();
    result.message = o["message"_L1].toString();
    m_files.append(result.file);
    QTimer::singleShot(std::chrono::minutes(KeepMinutes), this, [this, file = result.file] {
        QFile::remove(file);
        m_files.removeAll(file);
    });
    m_busy = false;
    emit finished(result);
}

void SamlLogin::fail(const QString &error)
{
    if (m_browser) {
        m_browser->cancel();
        m_browser->deleteLater();
        m_browser = nullptr;
    }
    td_saml_cancel(std::exchange(m_login, nullptr));
    m_busy = false;
    SamlResult result;
    result.name = m_name;
    result.error = error;
    emit finished(result);
}
