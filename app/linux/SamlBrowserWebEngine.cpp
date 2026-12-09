#include "SamlBrowser.h"

#include "Platform.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QEvent>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLoggingCategory>
#include <QNetworkCookie>
#include <QPointer>
#include <QSet>
#include <QTimer>
#include <QVBoxLayout>
#include <QWebEngineCookieStore>
#include <QWebEngineLoadingInfo>
#include <QWebEnginePage>
#include <QWebEngineProfile>
#include <QWebEngineScript>
#include <QWebEngineView>
#include <QWidget>

using namespace Qt::StringLiterals;

// What the window did, for finding out later why a login went wrong: hosts
// and steps only, never what was typed or received. On the app's standard
// error, which the session's journal keeps.
Q_LOGGING_CATEGORY(samlLog, "tunneldeck.saml", QtInfoMsg)

namespace {

// Before the application exists: Qt WebEngine wants its OpenGL contexts
// shared, and a page out of sight must not be slowed down (the push it
// waits for would be, with it), as WebKit is told on macOS.
const bool prepared = [] {
    QCoreApplication::setAttribute(Qt::AA_ShareOpenGLContexts);
    QByteArray flags = qgetenv("QTWEBENGINE_CHROMIUM_FLAGS");
    for (const char *flag : {"--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                             "--disable-backgrounding-occluded-windows"}) {
        if (!flags.contains(flag))
            flags += (flags.isEmpty() ? "" : " ") + QByteArray(flag);
    }
    qputenv("QTWEBENGINE_CHROMIUM_FLAGS", flags);
    return true;
}();

// Long enough to approve on the phone, short enough not to leave a window
// waiting forever.
constexpr int DeadlineSeconds = 300;
// A step submitted again too soon would be sent twice.
constexpr qint64 SubmitPauseMs = 4000;
constexpr int MaxSubmits = 12;

// The same storage for a profile every time, so that the identity
// provider's cookies are found again by the next login.
QString storageName(const QString &id)
{
    const QByteArray key = "io.github.iagodpassos.tunneldeck.saml:" + id.toUtf8();
    return u"saml-"_s + QString::fromLatin1(QCryptographicHash::hash(key, QCryptographicHash::Sha256).toHex().left(32));
}

// Whether a cookie would be sent to `host`.
bool sentTo(const QNetworkCookie &cookie, const QString &host)
{
    QString domain = cookie.domain().toLower();
    if (domain.startsWith(u'.'))
        domain.remove(0, 1);
    return !domain.isEmpty() && (host == domain || host.endsWith(u'.' + domain));
}

// The login never leaves https in the page itself; frames may load
// about:blank and the like. A link meant for a new window opens here.
class Page final : public QWebEnginePage
{
public:
    Page(QWebEngineProfile *profile, bool test, QObject *parent)
        : QWebEnginePage(profile, parent)
        , m_test(test)
    {
    }

protected:
    bool acceptNavigationRequest(const QUrl &url, NavigationType, bool isMainFrame) override
    {
        const QString scheme = url.scheme().toLower();
        // a test's page is given as text
        return !isMainFrame || scheme == u"https"_s || scheme == u"about"_s || (m_test && scheme == u"data"_s);
    }

    QWebEnginePage *createWindow(WebWindowType) override { return this; }

private:
    const bool m_test;
};

} // namespace

class SamlBrowserWebEngine final : public SamlBrowser
{
public:
    explicit SamlBrowserWebEngine(QObject *parent)
        : SamlBrowser(parent)
    {
        Q_UNUSED(prepared);
    }

    ~SamlBrowserWebEngine() override { cancel(); }

    void start(SamlRequest request) override
    {
        cancel();
        m_done = false;
        m_fillStopped = false;
        m_startedOver = false;
        m_ticking = false;
        m_submits = 0;
        m_lastSubmit.invalidate();
        m_logged.clear();
        m_stale.clear();
        m_scriptFailed = false;
        m_loginUrl = request.loginUrl;
        m_finalHost = request.finalUrl.host().toLower();
        m_tokenCookie = request.tokenCookie;
        m_errorCookie = request.errorCookie;
        m_hosts.clear();
        for (const QString &host : std::as_const(request.idpHosts))
            m_hosts << host.toLower();
        m_username = request.username;
        m_password = request.password;
        m_testHtml = request.testHtml;
        m_notice = request.notice;
        // the copy is this object's now
        request.password.fill(QChar(0));
        request.password.clear();

        m_profile = request.storeId.isEmpty() ? new QWebEngineProfile(this)
                                              : new QWebEngineProfile(storageName(request.storeId), this);
        if (!request.userAgent.isEmpty())
            m_profile->setHttpUserAgent(request.userAgent);
        m_page = new Page(m_profile, !m_testHtml.isEmpty(), this);

        m_pageWidget = new QWidget;
        m_pageWidget->setMinimumSize(360, 420);
        auto *layout = new QVBoxLayout(m_pageWidget);
        layout->setContentsMargins(0, 8, 0, 0);
        m_status = new QLabel;
        m_status->setWordWrap(true);
        m_status->setContentsMargins(12, 0, 12, 0);
        m_view = new QWebEngineView;
        m_view->setPage(m_page);
        layout->addWidget(m_status);
        layout->addWidget(m_view, 1);
        // the keyboard goes to the page from the start
        m_pageWidget->setFocusProxy(m_view);
        setStatus(m_notice);

        if (!isHosted()) {
            m_window = new QWidget;
            m_window->setWindowTitle(windowTitle(request.name));
            m_window->resize(520, 700);
            auto *windowLayout = new QVBoxLayout(m_window);
            windowLayout->setContentsMargins(0, 0, 0, 0);
            windowLayout->addWidget(m_pageWidget);
            m_window->installEventFilter(this);
            if (!request.hidden)
                present();
        }

        QObject::connect(m_page, &QWebEnginePage::loadingChanged, this, [this](const QWebEngineLoadingInfo &info) {
            loadingChanged(info);
        });
        QObject::connect(m_page, &QWebEnginePage::renderProcessTerminated, this, [this] {
            if (!m_done)
                QMetaObject::invokeMethod(m_page, [page = m_page] {
                    if (page)
                        page->triggerAction(QWebEnginePage::Reload);
                }, Qt::QueuedConnection);
        });

        // a token left by an earlier login would be taken for this one's:
        // what the store already has is listed first, and removed
        QWebEngineCookieStore *store = m_profile->cookieStore();
        m_preloading = true;
        QObject::connect(store, &QWebEngineCookieStore::cookieAdded, this,
                         [this](const QNetworkCookie &cookie) { cookieAdded(cookie); });
        store->loadAllCookies();
        QTimer::singleShot(500, this, [this, generation = m_generation] {
            if (generation != m_generation || m_done)
                return;
            m_preloading = false;
            load();
        });

        m_timer = new QTimer(this);
        QObject::connect(m_timer, &QTimer::timeout, this, [this] { tick(); });
        m_timer->start(1000);
        m_deadline = new QTimer(this);
        m_deadline->setSingleShot(true);
        QObject::connect(m_deadline, &QTimer::timeout, this,
                         [this] { fail(tr("The sign-in did not finish in %1 minutes.").arg(DeadlineSeconds / 60)); });
        m_deadline->start(DeadlineSeconds * 1000);
    }

    void present() override
    {
        if (isHosted()) {
            emit presentRequested();
            return;
        }
        if (!m_window)
            return;
        m_window->show();
        // a test must not take the keyboard from whoever is typing
        if (m_testHtml.isEmpty())
            Platform::bringToFront(m_window);
    }

    void cancel() override
    {
        ++m_generation;
        m_done = true;
        delete m_timer.data();
        delete m_deadline.data();
        if (m_page) {
            m_page->disconnect(this);
            m_page->triggerAction(QWebEnginePage::Stop);
        }
        if (m_profile)
            m_profile->cookieStore()->disconnect(this);
        // the page before its profile, the view before its page
        delete m_window.data();
        delete m_pageWidget.data();
        delete m_page.data();
        delete m_profile.data();
        m_password.fill(QChar(0));
        m_password.clear();
        m_username.clear();
    }

    QWidget *view() override
    {
        if (m_pageWidget && m_window && m_pageWidget->parent() == m_window) {
            // its own window is never shown from now on
            m_pageWidget->setParent(nullptr);
            qCInfo(samlLog) << "page shown in the app's window";
        }
        return m_pageWidget.data();
    }

protected:
    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (watched == m_window && event->type() == QEvent::Close && !m_done) {
            m_done = true;
            qCInfo(samlLog) << "sign-in window closed";
            QMetaObject::invokeMethod(this, [this] {
                cancel();
                emit closed();
            }, Qt::QueuedConnection);
        }
        return SamlBrowser::eventFilter(watched, event);
    }

private:
    void load()
    {
        if (m_testHtml.isEmpty())
            m_page->load(m_loginUrl);
        else
            m_page->setHtml(m_testHtml, m_loginUrl);
    }

    // Once: Entra lost the account on the way, which the user had no part
    // in. From the gateway's page, as a new login would.
    void startOver()
    {
        m_startedOver = true;
        m_submits = 0;
        m_lastSubmit.invalidate();
        m_logged.clear();
        qCInfo(samlLog) << "starting the sign-in over";
        load();
    }

    void setStatus(const QString &text)
    {
        if (m_status)
            m_status->setText(text);
    }

    void stage(Stage stage, const QString &detail)
    {
        if (m_done)
            return;
        setStatus(statusText(stage, detail));
        if (stage == Stage::Stopped)
            present();
        emit stageChanged(stage, detail);
    }

    // Reports once, later: whoever listens may delete this object.
    void succeed(QByteArray token)
    {
        if (m_done)
            return;
        m_done = true;
        qCInfo(samlLog) << "token received";
        QMetaObject::invokeMethod(this, [this, token]() mutable {
            cancel();
            emit succeeded(token);
            token.fill('\0');
        }, Qt::QueuedConnection);
    }

    void fail(const QString &reason)
    {
        if (m_done)
            return;
        m_done = true;
        qCInfo(samlLog).noquote() << "sign-in ended:" << reason;
        QMetaObject::invokeMethod(this, [this, reason] {
            cancel();
            emit failed(reason);
        }, Qt::QueuedConnection);
    }

    void cookieAdded(const QNetworkCookie &cookie)
    {
        const QString name = QString::fromUtf8(cookie.name());
        const bool token = name == m_tokenCookie;
        const bool error = !m_errorCookie.isEmpty() && name == m_errorCookie;
        if (m_done || (!token && !error))
            return;
        if (m_preloading) {
            // an earlier login's
            m_stale.insert(cookie.value());
            m_profile->cookieStore()->deleteCookie(cookie);
            return;
        }
        if (!sentTo(cookie, m_finalHost) || cookie.value().isEmpty() || m_stale.contains(cookie.value()))
            return;
        if (token) {
            succeed(cookie.value());
        } else {
            QByteArray said = cookie.value();
            said.replace('+', ' ');
            fail(tr("The gateway refused the sign-in: %1").arg(QUrl::fromPercentEncoding(said).left(200)));
        }
    }

    void loadingChanged(const QWebEngineLoadingInfo &info)
    {
        const QUrl url = info.url();
        switch (info.status()) {
        case QWebEngineLoadingInfo::LoadStartedStatus:
            // the path says which step it is; the query, never logged, holds
            // the request (a test's page is all path: not logged either)
            if (url.scheme() == u"data"_s)
                qCInfo(samlLog) << "loading a page given as text";
            else
                qCInfo(samlLog).noquote() << "loading" << url.host() + url.path();
            stage(Stage::Loading, url.host());
            break;
        case QWebEngineLoadingInfo::LoadSucceededStatus:
            if (!m_done && !m_fillStopped)
                setStatus(m_notice);
            tick();
            break;
        case QWebEngineLoadingInfo::LoadFailedStatus:
            // a navigation cancelled here (net::ERR_ABORTED)
            if (m_done || info.errorCode() == -3)
                break;
            qCInfo(samlLog).noquote() << "load failed:" << int(info.errorDomain()) << info.errorCode();
            setStatus(tr("The page could not be loaded: %1").arg(info.errorString()));
            break;
        case QWebEngineLoadingInfo::LoadStoppedStatus:
            break;
        }
    }

    // One step of filling in, when the page belongs to the identity provider.
    void tick()
    {
        if (m_done || m_fillStopped || m_ticking || !m_page)
            return;
        const QUrl url = m_page->url();
        const QString host = url.host().toLower();
        if (url.scheme().toLower() != u"https"_s || !m_hosts.contains(host))
            return;
        const bool submit = m_submits < MaxSubmits && (!m_lastSubmit.isValid() || m_lastSubmit.elapsed() >= SubmitPauseMs);
        const QJsonObject args{
            {u"hosts"_s, QJsonArray::fromStringList(m_hosts)},
            {u"username"_s, m_username},
            {u"password"_s, m_password},
            {u"submit"_s, submit},
        };
        // the script is a function's body; what it is given goes in as JSON,
        // as data, never as code
        QByteArray json = QJsonDocument(args).toJson(QJsonDocument::Compact);
        QString code = u"(function (args) {\n"_s + autofillScript() + u"\n})("_s + QString::fromUtf8(json) + u")"_s;
        json.fill('\0');
        m_ticking = true;
        QPointer<SamlBrowserWebEngine> me(this);
        const int generation = m_generation;
        m_page->runJavaScript(code, QWebEngineScript::ApplicationWorld, [me, generation, host](const QVariant &result) {
            if (!me || generation != me->m_generation)
                return;
            me->m_ticking = false;
            if (me->m_done)
                return;
            const QVariantMap answer = result.toMap();
            if (answer.isEmpty()) {
                // once is enough: it would be the same every second
                if (!me->m_scriptFailed)
                    qCWarning(samlLog) << "filling in the page gave no answer";
                me->m_scriptFailed = true;
                return;
            }
            me->handle(answer, host);
        });
        code.fill(QChar(0));
    }

    void handle(const QVariantMap &result, const QString &host)
    {
        QString state = result.value(u"state"_s).toString();
        const QString detail = result.value(u"detail"_s).toString();
        // each change once, not every second
        const QString logged = u"%1: %2 (%3)"_s.arg(host, state, detail);
        if (state == u"submitted"_s || logged != m_logged)
            qCInfo(samlLog).noquote() << "page of" << logged;
        m_logged = logged;
        if (state == u"lost"_s) {
            if (!m_startedOver) {
                startOver();
                return;
            }
            state = u"error"_s;
        }
        if (state == u"error"_s) {
            m_fillStopped = true;
            stage(Stage::Stopped, detail);
        } else if (state == u"submitted"_s) {
            m_lastSubmit.start();
            ++m_submits;
            stage(Stage::SigningIn, {});
        } else if (state == u"approve"_s) {
            stage(Stage::Approve, detail);
        }
    }

    QPointer<QWebEngineProfile> m_profile;
    QPointer<QWebEnginePage> m_page;
    QPointer<QWidget> m_window;
    QPointer<QWidget> m_pageWidget;
    QPointer<QWebEngineView> m_view;
    QPointer<QLabel> m_status;
    QPointer<QTimer> m_timer;
    QPointer<QTimer> m_deadline;
    QUrl m_loginUrl;
    QString m_finalHost;
    QString m_tokenCookie;
    QString m_errorCookie;
    QStringList m_hosts;
    QString m_username;
    QString m_password;
    QString m_testHtml;
    QString m_notice;
    QString m_logged;
    // the values of tokens an earlier login left
    QSet<QByteArray> m_stale;
    QElapsedTimer m_lastSubmit;
    int m_submits = 0;
    // what is still on its way belongs to a login that ended
    int m_generation = 0;
    bool m_done = true;
    bool m_preloading = false;
    bool m_ticking = false;
    bool m_fillStopped = false;
    bool m_scriptFailed = false;
    bool m_startedOver = false;
};

SamlBrowser *SamlBrowser::create(QObject *parent)
{
    return new SamlBrowserWebEngine(parent);
}

bool SamlBrowser::isSupported()
{
    return true;
}
