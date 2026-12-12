// The browser of the SAML login, against a page that goes through the
// steps of a Microsoft Entra login: account, password, push approval and
// "stay signed in?". Like Entra, it keeps fields out of sight for password
// managers. It records what was done to it in the token cookie it sets at
// the end, the way the gateway would.
//
// It needs a real window system: WebKit does not run offscreen. On Linux it
// runs Qt WebEngine on the session's display.

#include "Platform.h"
#include "SamlBrowser.h"

#include <QPointer>
#include <QSignalSpy>
#include <QTest>
#include <QVBoxLayout>
#include <QWidget>

using namespace Qt::StringLiterals;

#ifdef Q_OS_MACOS
bool postCommandKey(const QString &windowTitle, const QString &key);
#endif

namespace {

const auto Page = uR"html(<!doctype html>
<html><body>
<div id="account">
  <input type="email" name="loginfmt">
  <input type="password" name="passwd" id="prefill" tabindex="-1" aria-hidden="true"
         style="position:fixed; bottom:0; right:0; width:0; height:0; overflow:hidden; opacity:0">
  <input type="submit" value="Next" onclick="next()">
</div>
<div id="password" style="display:none">
  <div id="passwordError" style="display:none"></div>
  <input type="text" name="loginfmt" id="account2" tabindex="-1" style="position:absolute; left:-10000px">
  <input type="password" name="passwd">
  <a id="signInAnotherWay" href="#" onclick="other = true">Sign in another way</a>
  <input type="submit" value="Sign in" onclick="signIn()">
</div>
<div id="approve" style="display:none">
  <div>Approve sign in request</div>
  <div id="idRichContext_DisplaySign">42</div>
  <input type="checkbox" id="idChkBx_SAOTCAS_TD">
</div>
<div id="stay" style="display:none">
  <div>Stay signed in?</div>
  <input type="checkbox" id="KmsiCheckboxField">
  <input type="submit" id="idSIButton9" value="Yes" onclick="stay()">
</div>
<script>
let other = false, signIns = 0, remember = false, prefill = false;
const $ = (s) => document.querySelector(s);
const show = (id) => document.querySelectorAll('body > div').forEach((d) => d.style.display = d.id === id ? '' : 'none');
function next() {
  prefill = prefill || $('#prefill').value !== '';
  if ($('input[name=loginfmt]').value === 'user@example.com') show('password');
}
function signIn() {
  ++signIns;
  if (signIns > 1) document.cookie = 'acSamlv2Error=sent%20twice; path=/';
  prefill = prefill || $('#account2').value !== '';
  const password = $('#password input[name=passwd]');
  if (password.value === 'correct horse') {
    show('approve');
    setTimeout(() => { remember = $('#idChkBx_SAOTCAS_TD').checked; show('stay'); }, 2500);
  } else {
    password.value = '';
    $('#passwordError').textContent = 'Your account or password is incorrect.';
    $('#passwordError').style.display = '';
  }
}
function stay() {
  const flag = (b) => b ? 1 : 0;
  document.cookie = 'acSamlv2Token=kmsi' + flag($('#KmsiCheckboxField').checked) + '-remember' + flag(remember)
    + '-other' + flag(other) + '-signins' + signIns + '-prefill' + flag(prefill) + '; path=/';
}
EXTRA
</script>
</body></html>
)html"_s;

SamlRequest request(const QString &extra = {})
{
    SamlRequest r;
    r.name = u"Example"_s;
    r.loginUrl = QUrl(u"https://login.example.test/start"_s);
    r.finalUrl = QUrl(u"https://login.example.test/final"_s);
    r.tokenCookie = u"acSamlv2Token"_s;
    r.errorCookie = u"acSamlv2Error"_s;
    r.idpHosts = {u"login.example.test"_s};
    r.username = u"user@example.com"_s;
    r.password = u"correct horse"_s;
    r.testHtml = QString(Page).replace(u"EXTRA"_s, extra);
    return r;
}

// why there was no token: the failure, or else where the browser stopped
QString noToken(const QSignalSpy &failed, const QSignalSpy &stages)
{
    if (!failed.isEmpty())
        return failed.first()[0].toString();
    if (stages.isEmpty())
        return u"no answer"_s;
    const QList<QVariant> &last = stages.last();
    return u"no answer, last stage %1 (%2)"_s.arg(int(last[0].value<SamlBrowser::Stage>())).arg(last[1].toString());
}

} // namespace

class TestSaml : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase()
    {
        // no Dock icon, as in the app
        Platform::becomeTrayApp();
        QVERIFY(SamlBrowser::isSupported());
        QVERIFY(SamlBrowser::autofillScript().contains(u"args.hosts"_s));
    }

    void signsInStepByStep()
    {
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        QSignalSpy stages(browser.get(), &SamlBrowser::stageChanged);
        browser->start(request());
        QVERIFY2(ok.wait(40'000), qPrintable(failed.isEmpty() ? u"no answer"_s : failed[0][0].toString()));
        // both "don't ask again" boxes ticked, one password, never "another way",
        // nothing typed where a person could not
        QCOMPARE(ok[0][0].toByteArray(), "kmsi1-remember1-other0-signins1-prefill0");
        QVERIFY(failed.isEmpty());
        const auto approve = std::find_if(stages.begin(), stages.end(), [](const QList<QVariant> &s) {
            return s[0].value<SamlBrowser::Stage>() == SamlBrowser::Stage::Approve;
        });
        QVERIFY(approve != stages.end());
        QCOMPARE((*approve)[1].toString(), u"42"_s);
    }

    void signsInOutOfSight()
    {
        // as the app does it: the window only shows when the user is needed
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        SamlRequest r = request();
        r.hidden = true;
        browser->start(r);
        QVERIFY2(ok.wait(40'000), qPrintable(failed.isEmpty() ? u"no answer"_s : failed[0][0].toString()));
        QCOMPARE(ok[0][0].toByteArray(), "kmsi1-remember1-other0-signins1-prefill0");
    }

    void signsInInTheAppsWindow()
    {
        // hosted, as the app does it: out of sight first, then moved into a
        // window of the app, in the middle of the login
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        browser->setHosted(true);
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        QSignalSpy asked(browser.get(), &SamlBrowser::presentRequested);
        SamlRequest r = request();
        r.hidden = true;
        QVERIFY(!browser->view());
        browser->start(r);
        QTest::qWait(1'500);
        browser->present();
        QCOMPARE(asked.size(), 1);
        QWidget host;
        host.setWindowTitle(u"Host"_s);
        auto *layout = new QVBoxLayout(&host);
        QPointer<QWidget> view = browser->view();
        QVERIFY(view);
        QCOMPARE(browser->view(), view.data());
        layout->addWidget(view);
        host.resize(520, 720);
        host.show();
        QVERIFY2(ok.wait(40'000), qPrintable(failed.isEmpty() ? u"no answer"_s : failed[0][0].toString()));
        QCOMPARE(ok[0][0].toByteArray(), "kmsi1-remember1-other0-signins1-prefill0");
        // the page goes with the login
        QVERIFY(!view);
    }

#ifdef Q_OS_MACOS
    // the app has no Edit menu on macOS, which is what turns ⌘V into a
    // command; on Linux the page takes the keys itself
    void editKeysReachThePageInTheAppsWindow()
    {
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        browser->setHosted(true);
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        SamlRequest r = request(u"const f = $('input[name=loginfmt]'); f.value = 'typed'; f.focus();"
                                u"document.addEventListener('selectionchange', () => {"
                                u"  if (document.activeElement === f && String(getSelection()) === 'typed')"
                                u"    document.cookie = 'acSamlv2Token=selected; path=/'; });"_s);
        r.username.clear();
        r.password.clear();
        r.hidden = true;
        browser->start(r);
        QWidget host;
        host.setWindowTitle(u"Host with the page"_s);
        auto *layout = new QVBoxLayout(&host);
        layout->addWidget(browser->view());
        host.resize(520, 720);
        host.show();
        QTest::qWait(2'000);
        QVERIFY(ok.isEmpty());
        QVERIFY(postCommandKey(u"Host with the page"_s, u"a"_s));
        QVERIFY2(ok.wait(5'000), qPrintable(failed.isEmpty() ? u"nothing selected"_s : failed[0][0].toString()));
        QCOMPARE(ok[0][0].toByteArray(), "selected");
    }
#endif

    void givesTheLoginUpInTheAppsWindow()
    {
        // ended while shown: nothing left behind, and nothing reported
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        browser->setHosted(true);
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy closed(browser.get(), &SamlBrowser::closed);
        SamlRequest r = request();
        r.hidden = true;
        browser->start(r);
        QWidget host;
        auto *layout = new QVBoxLayout(&host);
        QPointer<QWidget> view = browser->view();
        layout->addWidget(view);
        host.show();
        QTest::qWait(1'000);
        browser->cancel();
        QVERIFY(!view);
        QTest::qWait(1'000);
        QVERIFY(ok.isEmpty());
        QVERIFY(closed.isEmpty());
        host.close();
    }

    void submitsTheAccountAgain()
    {
        // Entra drops a click that comes while it still sets the page up
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        browser->start(request(u"let nexts = 0; const ready = next; next = () => { if (++nexts > 1) ready(); };"_s));
        QVERIFY2(ok.wait(40'000), qPrintable(failed.isEmpty() ? u"no answer"_s : failed[0][0].toString()));
        QCOMPARE(ok[0][0].toByteArray(), "kmsi1-remember1-other0-signins1-prefill0");
    }

    void waitsForThePageToSettle()
    {
        // Entra takes a click on a page it put up a moment ago, and loses the
        // account: the password then goes without it
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        browser->start(request(u"const born = Date.now(); const ready = next; next = () => {"
                               " if (Date.now() - born < 1200) document.cookie = 'acSamlv2Error=lost; path=/';"
                               " ready(); };"_s));
        QVERIFY2(ok.wait(40'000), qPrintable(failed.isEmpty() ? u"no answer"_s : failed[0][0].toString()));
        QCOMPARE(ok[0][0].toByteArray(), "kmsi1-remember1-other0-signins1-prefill0");
    }

    void startsOverWhenEntraLosesTheAccount()
    {
        // the first time only: the page is loaded again from the start; the
        // page counts its loads in sessionStorage, which the next load sees
        // at once (a cookie written just before may not be there yet)
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        QSignalSpy stages(browser.get(), &SamlBrowser::stageChanged);
        browser->start(request(u"if (!sessionStorage.getItem('tries')) { sessionStorage.setItem('tries', '1');"
                               " document.body.insertAdjacentHTML('afterbegin',"
                               " '<p>AADSTS90100: login parameter is empty or not valid.</p>'); }"_s));
        QVERIFY2(ok.wait(40'000), qPrintable(noToken(failed, stages)));
        QCOMPARE(ok[0][0].toByteArray(), "kmsi1-remember1-other0-signins1-prefill0");
        // loaded twice: the error was seen, and the second page went through
        const auto loads = std::count_if(stages.begin(), stages.end(), [](const QList<QVariant> &s) {
            return s[0].value<SamlBrowser::Stage>() == SamlBrowser::Stage::Loading;
        });
        QCOMPARE(loads, 2);
    }

    void neverSendsAWrongPasswordTwice()
    {
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        QSignalSpy stages(browser.get(), &SamlBrowser::stageChanged);
        SamlRequest r = request();
        r.password = u"wrong"_s;
        browser->start(r);
        QTRY_VERIFY_WITH_TIMEOUT(
            std::any_of(stages.begin(), stages.end(), [](const QList<QVariant> &s) {
                return s[0].value<SamlBrowser::Stage>() == SamlBrowser::Stage::Stopped;
            }),
            30'000);
        // the page would set the error cookie on a second attempt
        QTest::qWait(6'000);
        QVERIFY(failed.isEmpty());
        QVERIFY(ok.isEmpty());
        browser->cancel();
    }

    void stopsAtEntrasOwnError()
    {
        // a page Entra shows when it turns a sign-in down, with nothing
        // marked; this one, on every load, after the login started over once
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy stages(browser.get(), &SamlBrowser::stageChanged);
        browser->start(request(u"document.body.insertAdjacentHTML('afterbegin',"
                               " '<p>AADSTS90100: login parameter is empty or not valid.</p>');"_s));
        QTRY_VERIFY_WITH_TIMEOUT(
            std::any_of(stages.begin(), stages.end(), [](const QList<QVariant> &s) {
                return s[0].value<SamlBrowser::Stage>() == SamlBrowser::Stage::Stopped
                    && s[1].toString() == u"AADSTS90100: login parameter is empty or not valid."_s;
            }),
            30'000);
        browser->cancel();
    }

    void touchesNothingOutsideTheIdentityProvider()
    {
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        SamlRequest r = request(u"$('input[name=loginfmt]').addEventListener('input', () => "
                                u"document.cookie = 'acSamlv2Error=touched; path=/');"_s);
        r.idpHosts = {u"other.example.test"_s};
        browser->start(r);
        QTest::qWait(4'000);
        QVERIFY(failed.isEmpty());
        browser->cancel();
    }

    void reportsTheGatewaysError()
    {
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        browser->start(request(u"document.cookie = 'acSamlv2Error=Access+denied%21; path=/';"_s));
        QVERIFY(failed.wait(20'000));
        QCOMPARE(failed[0][0].toString(), u"The gateway refused the sign-in: Access denied!"_s);
    }

#ifdef Q_OS_MACOS
    // ⌘A stands for ⌘V, which would need the user's clipboard: both are
    // menu commands, and the app has no menu for them
    void editKeysReachThePage()
    {
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        // an email field has no selectionStart; the document's selection tells
        SamlRequest r = request(u"const f = $('input[name=loginfmt]'); f.value = 'typed'; f.focus();"
                                u"document.addEventListener('selectionchange', () => {"
                                u"  if (document.activeElement === f && String(getSelection()) === 'typed')"
                                u"    document.cookie = 'acSamlv2Token=selected; path=/'; });"_s);
        r.username.clear();
        r.password.clear();
        browser->start(r);
        QTest::qWait(2'000);
        QVERIFY(ok.isEmpty());
        QVERIFY(postCommandKey(u"Sign in to Example"_s, u"a"_s));
        QVERIFY2(ok.wait(5'000), qPrintable(failed.isEmpty() ? u"nothing selected"_s : failed[0][0].toString()));
        QCOMPARE(ok[0][0].toByteArray(), "selected");
    }
#endif

    void ignoresCookiesOfOtherHosts()
    {
        std::unique_ptr<SamlBrowser> browser(SamlBrowser::create());
        QSignalSpy ok(browser.get(), &SamlBrowser::succeeded);
        QSignalSpy failed(browser.get(), &SamlBrowser::failed);
        SamlRequest r = request(u"document.cookie = 'acSamlv2Token=stray; path=/';"_s);
        r.finalUrl = QUrl(u"https://gateway.example.test/final"_s);
        browser->start(r);
        QTest::qWait(3'000);
        QVERIFY(ok.isEmpty());
        QVERIFY(failed.isEmpty());
        browser->cancel();
    }
};

QTEST_MAIN(TestSaml)
#include "tst_saml.moc"
