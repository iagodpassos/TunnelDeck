#include "SamlLogin.h"

#include "tunneldeck.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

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
    return e.isEmpty() ? SamlLogin::tr("The sign-in could not be started.") : e;
}

} // namespace

SamlLogin::SamlLogin(QObject *parent)
    : QObject(parent)
{
    m_pool.setMaxThreadCount(1);
    m_patience.setSingleShot(true);
    m_patience.setInterval(std::chrono::seconds(PatienceSeconds));
    connect(&m_patience, &QTimer::timeout, this, &SamlLogin::stuck);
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
}

QString SamlLogin::stageText(SamlBrowser::Stage stage, const QString &detail)
{
    switch (stage) {
    case SamlBrowser::Stage::Loading:
    case SamlBrowser::Stage::SigningIn:
        return tr("Signing in…");
    case SamlBrowser::Stage::Approve:
        return detail.isEmpty() ? tr("Approve the sign-in on your phone")
                                : tr("Approve the sign-in on your phone: %1").arg(detail);
    case SamlBrowser::Stage::Stopped:
        break;
    }
    return tr("The sign-in needs you");
}

bool SamlLogin::start(const QString &profileId)
{
    if (m_busy)
        return false;
    m_busy = true;
    m_id = profileId;
    m_name.clear();
    const QByteArray id = profileId.toUtf8();
    m_pool.start([this, id] {
        TdSamlLogin *login = nullptr;
        const QByteArray json = takeString(td_saml_begin(id.constData(), &login));
        QMetaObject::invokeMethod(this, [this, json, login] { begun(json, login); }, Qt::QueuedConnection);
    });
    return true;
}

void SamlLogin::present()
{
    if (m_browser)
        m_browser->present();
}

QWidget *SamlLogin::view() const
{
    return m_browser ? m_browser->view() : nullptr;
}

void SamlLogin::cancel()
{
    // once the token is out, the connection is the service's to undo
    if (m_browser)
        done({});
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
        fail(tr("This system has no browser for the sign-in yet."));
        return;
    }
    connect(m_browser, &SamlBrowser::stageChanged, this, &SamlLogin::stage);
    connect(m_browser, &SamlBrowser::succeeded, this, &SamlLogin::tokenReceived);
    connect(m_browser, &SamlBrowser::failed, this, &SamlLogin::fail);
    // given up by the user: nothing to report but that it is over
    connect(m_browser, &SamlBrowser::closed, this, [this] { done({}); });
    m_browser->setHosted(m_hosted);
    connect(m_browser, &SamlBrowser::presentRequested, this, [this] { emit viewRequested(m_id); });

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
    request.hidden = true;
    m_stage = SamlBrowser::Stage::Loading;
    m_detail.clear();
    m_patience.start();
    emit stageChanged(m_id, stageText(m_stage, m_detail), {}, false);
    m_browser->start(request);
    request.password.fill(QChar(0));
}

void SamlLogin::stage(SamlBrowser::Stage stage, const QString &detail)
{
    // the page reports where it stands every second: only a change counts
    if (stage == m_stage && detail == m_detail)
        return;
    m_stage = stage;
    m_detail = detail;
    m_patience.start();
    const bool approving = stage == SamlBrowser::Stage::Approve;
    emit stageChanged(m_id, stageText(stage, detail), approving ? detail : QString(),
                      approving || stage == SamlBrowser::Stage::Stopped);
    // a number to type on the phone is only on the page
    if (stage == SamlBrowser::Stage::Stopped || (stage == SamlBrowser::Stage::Approve && !detail.isEmpty()))
        present();
}

void SamlLogin::stuck()
{
    // the phone is where the user is needed, not the window
    if (m_stage == SamlBrowser::Stage::Approve && m_detail.isEmpty())
        return;
    present();
}

void SamlLogin::tokenReceived(QByteArray token)
{
    m_patience.stop();
    m_browser->deleteLater();
    m_browser = nullptr;
    emit stageChanged(m_id, tr("Connecting…"), {}, false);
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
    if (m_closing)
        return;
    const QJsonObject o = QJsonDocument::fromJson(json).object();
    if (!o["ok"_L1].toBool()) {
        fail(readError(o));
        return;
    }
    done({}, o["message"_L1].toString());
}

void SamlLogin::fail(const QString &error)
{
    done(error.isEmpty() ? tr("The sign-in failed.") : error);
}

void SamlLogin::done(const QString &error, const QString &message)
{
    m_patience.stop();
    if (m_browser) {
        m_browser->cancel();
        m_browser->deleteLater();
        m_browser = nullptr;
    }
    td_saml_cancel(std::exchange(m_login, nullptr));
    m_busy = false;
    emit finished({m_id, m_name, error, message});
}
