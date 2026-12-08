#include "SamlBrowser.h"

#include "Platform.h"

#include <QCoreApplication>
#include <QPointer>
#include <QWidget>
#include <QWindow>

#import <AppKit/AppKit.h>
#import <CommonCrypto/CommonDigest.h>
#import <WebKit/WebKit.h>
#import <os/log.h>

class SamlBrowserMac;

// Runs one login: the window, the page, the cookies and the filling in.
@interface TDSamlController : NSObject <WKNavigationDelegate, WKUIDelegate, WKHTTPCookieStoreObserver, NSWindowDelegate>
- (instancetype)initWithOwner:(SamlBrowserMac *)owner;
- (void)startWith:(const SamlRequest &)request title:(NSString *)title script:(NSString *)script;
- (void)setStatus:(NSString *)text;
// Shows the window, at once in front of the other apps'.
- (void)present;
// Takes the page and its status line out of the window, for the app's own.
- (NSView *)detach;
// Ends the login without reporting anything.
- (void)close;
@end

class SamlBrowserMac final : public SamlBrowser
{
    // its texts are under its own name: there is no Q_OBJECT to say it
    Q_DECLARE_TR_FUNCTIONS(SamlBrowserMac)

public:
    explicit SamlBrowserMac(QObject *parent)
        : SamlBrowser(parent)
    {
    }

    ~SamlBrowserMac() override { cancel(); }

    void start(SamlRequest request) override
    {
        cancel();
        m_controller = [[TDSamlController alloc] initWithOwner:this];
        [m_controller startWith:request
                          title:tr("Sign in to %1").arg(request.name).toNSString()
                         script:autofillScript().toNSString()];
        // the controller holds its own copy now
        request.password.fill(QChar(0));
        request.password.clear();
    }

    void present() override
    {
        if (isHosted())
            emit presentRequested();
        else
            [m_controller present];
    }

    void cancel() override
    {
        // the page leaves the app's window before its widget goes
        [m_controller close];
        m_controller = nil;
        delete m_view.data();
    }

    QWidget *view() override
    {
        if (!m_view && m_controller) {
            NSView *page = [m_controller detach];
            m_view = QWidget::createWindowContainer(QWindow::fromWinId(WId(page)));
            m_view->setMinimumSize(360, 420);
            m_view->setFocusPolicy(Qt::StrongFocus);
        }
        return m_view.data();
    }

    // From the controller.

    void reportStage(Stage stage, const QString &detail)
    {
        [m_controller setStatus:statusText(stage, detail).toNSString()];
        if (stage == Stage::Stopped)
            present();
        emit stageChanged(stage, detail);
    }

    // Both are delivered later: the controller is still running, and
    // whoever listens may delete this object.
    void reportSuccess(QByteArray token)
    {
        QMetaObject::invokeMethod(this, [this, token]() mutable {
            cancel();
            emit succeeded(token);
            token.fill('\0');
        }, Qt::QueuedConnection);
    }

    void reportFailure(const QString &reason)
    {
        QMetaObject::invokeMethod(this, [this, reason] {
            cancel();
            emit failed(reason);
        }, Qt::QueuedConnection);
    }

    void reportClosed()
    {
        QMetaObject::invokeMethod(this, [this] {
            cancel();
            emit closed();
        }, Qt::QueuedConnection);
    }

    static QString statusText(Stage stage, const QString &detail)
    {
        switch (stage) {
        case Stage::Loading:
            return tr("Loading %1…").arg(detail);
        case Stage::SigningIn:
            return tr("Signing in…");
        case Stage::Approve:
            return detail.isEmpty() ? tr("Approve the sign-in on your phone.")
                                    : tr("Approve the sign-in on your phone: %1").arg(detail);
        case Stage::Stopped:
            return tr("The page shows an error, so it is no longer filled in for you. "
                      "Check it and finish signing in yourself.");
        }
        return {};
    }

private:
    TDSamlController *m_controller = nil;
    QPointer<QWidget> m_view;
};

SamlBrowser *SamlBrowser::create(QObject *parent)
{
    return new SamlBrowserMac(parent);
}

bool SamlBrowser::isSupported()
{
    return true;
}

namespace {

// The same identifier for a profile every time, so that its cookies are
// found again by the next login.
NSUUID *storeIdentifier(const QString &id)
{
    const QByteArray key = "io.github.iagodpassos.tunneldeck.saml:" + id.toUtf8();
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(key.constData(), CC_LONG(key.size()), digest);
    // a name-based UUID
    digest[6] = (digest[6] & 0x0f) | 0x50;
    digest[8] = (digest[8] & 0x3f) | 0x80;
    return [[NSUUID alloc] initWithUUIDBytes:digest];
}

// What the window did, for finding out later why a login went wrong:
// `log show --predicate 'subsystem == "io.github.iagodpassos.tunneldeck"'`.
// Hosts and steps only, never what was typed or received.
os_log_t samlLog()
{
    static os_log_t log = os_log_create("io.github.iagodpassos.tunneldeck", "saml");
    return log;
}

// The command of an editing key: the app has no Edit menu, which is what
// turns ⌘V and the like into commands, so without this nothing could be
// pasted into the page.
SEL editAction(NSEvent *event)
{
    const NSEventModifierFlags mods = event.modifierFlags
        & (NSEventModifierFlagCommand | NSEventModifierFlagShift | NSEventModifierFlagOption | NSEventModifierFlagControl);
    NSString *key = event.charactersIgnoringModifiers.lowercaseString;
    if (mods == (NSEventModifierFlagCommand | NSEventModifierFlagShift))
        return [key isEqualToString:@"z"] ? @selector(redo:) : nil;
    if (mods != NSEventModifierFlagCommand)
        return nil;
    NSDictionary<NSString *, NSString *> *actions = @{
        @"x": @"cut:", @"c": @"copy:", @"v": @"paste:", @"a": @"selectAll:", @"z": @"undo:", @"w": @"performClose:",
    };
    NSString *action = actions[key];
    return action ? NSSelectorFromString(action) : nil;
}

// Whether a cookie would be sent to `host`.
bool sentTo(NSHTTPCookie *cookie, NSString *host)
{
    NSString *domain = cookie.domain.lowercaseString;
    if ([domain hasPrefix:@"."])
        domain = [domain substringFromIndex:1];
    return [host isEqualToString:domain] || [host hasSuffix:[@"." stringByAppendingString:domain]];
}

bool samePage(NSURL *a, NSURL *b)
{
    return a && b && [a.scheme.lowercaseString isEqualToString:b.scheme.lowercaseString]
        && [a.host.lowercaseString isEqualToString:b.host.lowercaseString]
        && [(a.path ?: @"") isEqualToString:(b.path ?: @"")];
}

// Long enough to approve on the phone, short enough not to leave a window
// waiting forever.
constexpr NSTimeInterval Deadline = 300;
// A step submitted again too soon would be sent twice.
constexpr CFAbsoluteTime SubmitPause = 4;
constexpr int MaxSubmits = 12;

} // namespace

// What holds the status line and the page, in their window or in the app's;
// the keyboard goes to the page wherever it lands.
@interface TDSamlPageView : NSView
@property (weak) NSView *focusView;
@end

@implementation TDSamlPageView

- (void)viewDidMoveToWindow
{
    [super viewDidMoveToWindow];
    if (self.window && self.focusView)
        [self.window makeFirstResponder:self.focusView];
}

@end

@implementation TDSamlController {
    SamlBrowserMac *_owner;
    NSWindow *_window;
    TDSamlPageView *_page;
    BOOL _detached;
    NSTextField *_status;
    WKWebView *_webView;
    WKContentWorld *_world;
    NSTimer *_timer;
    NSTimer *_deadline;
    NSString *_script;
    NSURL *_loginUrl;
    NSURL *_finalUrl;
    NSString *_finalHost;
    NSString *_tokenCookie;
    NSString *_errorCookie;
    NSArray<NSString *> *_hosts;
    NSString *_username;
    NSString *_password;
    NSString *_testHtml;
    NSString *_notice;
    NSString *_logged;
    id _keyMonitor;
    BOOL _done;
    BOOL _observing;
    BOOL _ticking;
    BOOL _fillStopped;
    BOOL _scriptFailed;
    BOOL _startedOver;
    CFAbsoluteTime _lastSubmit;
    int _submits;
}

- (instancetype)initWithOwner:(SamlBrowserMac *)owner
{
    if ((self = [super init]))
        _owner = owner;
    return self;
}

- (void)startWith:(const SamlRequest &)request title:(NSString *)title script:(NSString *)script
{
    _script = script;
    _loginUrl = request.loginUrl.toNSURL();
    _finalUrl = request.finalUrl.toNSURL();
    _finalHost = request.finalUrl.host().toLower().toNSString();
    _tokenCookie = request.tokenCookie.toNSString();
    _errorCookie = request.errorCookie.isEmpty() ? nil : request.errorCookie.toNSString();
    NSMutableArray<NSString *> *hosts = [NSMutableArray array];
    for (const QString &host : request.idpHosts)
        [hosts addObject:host.toLower().toNSString()];
    _hosts = hosts;
    _username = request.username.toNSString();
    _password = request.password.toNSString();
    _testHtml = request.testHtml.isEmpty() ? nil : request.testHtml.toNSString();
    _notice = request.notice.toNSString();

    WKWebViewConfiguration *config = [[WKWebViewConfiguration alloc] init];
    // out of sight, the page would be slowed down and the push it waits for
    // with it
    config.preferences.inactiveSchedulingPolicy = WKInactiveSchedulingPolicyNone;
    config.websiteDataStore = request.storeId.isEmpty()
        ? [WKWebsiteDataStore nonPersistentDataStore]
        : [WKWebsiteDataStore dataStoreForIdentifier:storeIdentifier(request.storeId)];
    _world = [WKContentWorld worldWithName:@"TunnelDeck"];
    _webView = [[WKWebView alloc] initWithFrame:NSZeroRect configuration:config];
    _webView.navigationDelegate = self;
    _webView.UIDelegate = self;
    if (!request.userAgent.isEmpty())
        _webView.customUserAgent = request.userAgent.toNSString();

    _window = [[NSWindow alloc]
        initWithContentRect:NSMakeRect(0, 0, 520, 700)
                  styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable
                            | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable
                    backing:NSBackingStoreBuffered
                      defer:NO];
    _window.releasedWhenClosed = NO;
    _window.title = title;
    _window.delegate = self;
    _status = [NSTextField wrappingLabelWithString:@""];
    _status.translatesAutoresizingMaskIntoConstraints = NO;
    _webView.translatesAutoresizingMaskIntoConstraints = NO;
    _page = [[TDSamlPageView alloc] initWithFrame:NSMakeRect(0, 0, 520, 700)];
    _page.focusView = _webView;
    NSView *content = _page;
    [content addSubview:_status];
    [content addSubview:_webView];
    [NSLayoutConstraint activateConstraints:@[
        [_status.topAnchor constraintEqualToAnchor:content.topAnchor constant:8],
        [_status.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:12],
        [_status.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-12],
        [_webView.topAnchor constraintEqualToAnchor:_status.bottomAnchor constant:8],
        [_webView.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [_webView.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [_webView.bottomAnchor constraintEqualToAnchor:content.bottomAnchor],
    ]];
    _window.contentView = _page;
    [_window center];
    // the keyboard goes to the page from the start
    _window.initialFirstResponder = _webView;
    [_window makeFirstResponder:_webView];
    [self setStatus:_notice];
    if (!request.hidden)
        [self present];

    // before anything else sees the key, the way a menu would
    __weak TDSamlController *weakSelf = self;
    _keyMonitor = [NSEvent addLocalMonitorForEventsMatchingMask:NSEventMaskKeyDown
                                                        handler:^NSEvent *(NSEvent *event) {
                                                            TDSamlController *me = weakSelf;
                                                            return me && [me performEditKey:event] ? nil : event;
                                                        }];

    // a token left by an earlier login would be taken for this one's
    WKHTTPCookieStore *store = config.websiteDataStore.httpCookieStore;
    [store getAllCookies:^(NSArray<NSHTTPCookie *> *cookies) {
        dispatch_group_t group = dispatch_group_create();
        for (NSHTTPCookie *cookie in cookies) {
            if ([cookie.name isEqualToString:self->_tokenCookie]
                || (self->_errorCookie && [cookie.name isEqualToString:self->_errorCookie])) {
                dispatch_group_enter(group);
                [store deleteCookie:cookie completionHandler:^{ dispatch_group_leave(group); }];
            }
        }
        dispatch_group_notify(group, dispatch_get_main_queue(), ^{
            if (self->_done)
                return;
            [store addObserver:self];
            self->_observing = YES;
            [self load];
        });
    }];

    _timer = [NSTimer scheduledTimerWithTimeInterval:1 target:self selector:@selector(tick) userInfo:nil repeats:YES];
    _deadline = [NSTimer scheduledTimerWithTimeInterval:Deadline
                                                 target:self
                                               selector:@selector(timedOut)
                                               userInfo:nil
                                                repeats:NO];
}

- (void)load
{
    if (_testHtml)
        [_webView loadHTMLString:_testHtml baseURL:_loginUrl];
    else
        [_webView loadRequest:[NSURLRequest requestWithURL:_loginUrl]];
}

// Once: Entra lost the account on the way, which the user had no part in.
// From the gateway's page, as a new login would: the gateway cannot tie it
// to the first, since the browser's cookies are not the library's.
- (void)startOver
{
    _startedOver = YES;
    _submits = 0;
    _lastSubmit = 0;
    _logged = nil;
    os_log(samlLog(), "starting the sign-in over");
    [self load];
}

- (BOOL)performEditKey:(NSEvent *)event
{
    NSWindow *window = _webView.window;
    if (_done || !window || event.window != window)
        return NO;
    SEL action = editAction(event);
    NSResponder *responder = window.firstResponder ?: window;
    if (_detached) {
        // in the app's window, which has an Edit menu of its own, only while
        // the page has the keyboard; closing is the window's business
        const bool inPage = [responder isKindOfClass:NSView.class] && [(NSView *)responder isDescendantOf:_webView];
        if (!inPage || action == @selector(performClose:))
            return NO;
    }
    return action && [responder tryToPerform:action with:nil];
}

- (NSView *)detach
{
    if (!_detached) {
        _detached = YES;
        // its own window is never shown from now on
        _window.contentView = [[NSView alloc] initWithFrame:NSZeroRect];
        _page.translatesAutoresizingMaskIntoConstraints = YES;
        os_log(samlLog(), "page shown in the app's window");
    }
    return _page;
}

- (void)setStatus:(NSString *)text
{
    _status.stringValue = text;
}

- (void)present
{
    if (_detached)
        return;
    // a test must not take the keyboard from whoever is typing
    if (_testHtml) {
        [_window orderFront:nil];
        return;
    }
    // after 1Password's approval it would open behind (see Platform.h)
    [_window makeKeyAndOrderFront:nil];
    [_window orderFrontRegardless];
    Platform::activate();
}

- (void)close
{
    _done = YES;
    _owner = nullptr;
    [_timer invalidate];
    [_deadline invalidate];
    _timer = nil;
    _deadline = nil;
    if (_keyMonitor)
        [NSEvent removeMonitor:_keyMonitor];
    _keyMonitor = nil;
    if (_observing)
        [_webView.configuration.websiteDataStore.httpCookieStore removeObserver:self];
    _observing = NO;
    [_webView stopLoading];
    _webView.navigationDelegate = nil;
    _webView.UIDelegate = nil;
    _window.delegate = nil;
    [_window close];
    if (_detached)
        [_page removeFromSuperview];
    // what can be let go of; NSString offers no way to wipe it
    _password = nil;
    _username = nil;
}

// Reports once, and only while someone listens.
- (void)succeed:(NSString *)token
{
    if (_done)
        return;
    _done = YES;
    os_log(samlLog(), "token received");
    if (_owner)
        _owner->reportSuccess(QByteArray::fromNSData([token dataUsingEncoding:NSUTF8StringEncoding]));
}

- (void)fail:(const QString &)reason
{
    if (_done)
        return;
    _done = YES;
    os_log(samlLog(), "sign-in ended: %{public}s", qPrintable(reason));
    if (_owner)
        _owner->reportFailure(reason);
}

- (void)stage:(SamlBrowser::Stage)stage detail:(const QString &)detail
{
    if (!_done && _owner)
        _owner->reportStage(stage, detail);
}

- (void)timedOut
{
    [self fail:SamlBrowser::tr("The sign-in did not finish in %1 minutes.").arg(int(Deadline / 60))];
}

- (void)checkCookies
{
    if (_done)
        return;
    [_webView.configuration.websiteDataStore.httpCookieStore getAllCookies:^(NSArray<NSHTTPCookie *> *cookies) {
        for (NSHTTPCookie *cookie in cookies) {
            if (self->_done || !sentTo(cookie, self->_finalHost) || cookie.value.length == 0)
                continue;
            if ([cookie.name isEqualToString:self->_tokenCookie]) {
                [self succeed:cookie.value];
            } else if (self->_errorCookie && [cookie.name isEqualToString:self->_errorCookie]) {
                NSString *said = [cookie.value stringByReplacingOccurrencesOfString:@"+" withString:@" "];
                said = said.stringByRemovingPercentEncoding ?: said;
                [self fail:SamlBrowser::tr("The gateway refused the sign-in: %1")
                               .arg(QString::fromNSString(said).left(200))];
            }
        }
    }];
}

- (void)cookiesDidChangeInCookieStore:(WKHTTPCookieStore *)cookieStore
{
    [self checkCookies];
}

// One step of filling in, when the page belongs to the identity provider.
- (void)tick
{
    if (_done || _fillStopped || _ticking || _webView.URL == nil)
        return;
    NSURL *url = _webView.URL;
    if (![url.scheme.lowercaseString isEqualToString:@"https"] || ![_hosts containsObject:url.host.lowercaseString])
        return;
    const BOOL submit = _submits < MaxSubmits && CFAbsoluteTimeGetCurrent() - _lastSubmit >= SubmitPause;
    NSDictionary *args = @{
        @"args": @{
            @"hosts": _hosts,
            @"username": _username ?: @"",
            @"password": _password ?: @"",
            @"submit": @(submit),
        },
    };
    _ticking = YES;
    [_webView callAsyncJavaScript:_script
                        arguments:args
                          inFrame:nil
                   inContentWorld:_world
                completionHandler:^(id result, NSError *error) {
                    self->_ticking = NO;
                    if (self->_done)
                        return;
                    if (error) {
                        // once is enough: it would be the same every second
                        if (!self->_scriptFailed)
                            qWarning("TunnelDeck: filling in the page failed: %s",
                                     error.localizedDescription.UTF8String);
                        self->_scriptFailed = YES;
                        return;
                    }
                    if ([result isKindOfClass:NSDictionary.class])
                        [self handle:result on:url.host.lowercaseString];
                }];
}

- (void)handle:(NSDictionary *)result on:(NSString *)host
{
    NSString *state = [result[@"state"] isKindOfClass:NSString.class] ? result[@"state"] : @"";
    NSString *detail = [result[@"detail"] isKindOfClass:NSString.class] ? result[@"detail"] : @"";
    // each change once, not every second
    NSString *logged = [NSString stringWithFormat:@"%@: %@ (%@)", host, state, detail];
    if ([state isEqualToString:@"submitted"] || ![logged isEqualToString:_logged])
        os_log(samlLog(), "page of %{public}@", logged);
    _logged = logged;
    if ([state isEqualToString:@"lost"]) {
        if (!_startedOver) {
            [self startOver];
            return;
        }
        state = @"error";
    }
    if ([state isEqualToString:@"error"]) {
        _fillStopped = YES;
        [self stage:SamlBrowser::Stage::Stopped detail:QString::fromNSString(detail)];
    } else if ([state isEqualToString:@"submitted"]) {
        _lastSubmit = CFAbsoluteTimeGetCurrent();
        ++_submits;
        [self stage:SamlBrowser::Stage::SigningIn detail:QString()];
    } else if ([state isEqualToString:@"approve"]) {
        [self stage:SamlBrowser::Stage::Approve detail:QString::fromNSString(detail)];
    }
}

// Navigation

- (void)webView:(WKWebView *)webView
    decidePolicyForNavigationAction:(WKNavigationAction *)action
                    decisionHandler:(void (^)(WKNavigationActionPolicy))decisionHandler
{
    // the login never leaves https; frames may load about:blank and the like
    NSString *scheme = action.request.URL.scheme.lowercaseString;
    const bool mainFrame = action.targetFrame == nil || action.targetFrame.isMainFrame;
    const bool allowed = [scheme isEqualToString:@"https"] || [scheme isEqualToString:@"about"];
    decisionHandler(allowed || !mainFrame ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}

- (WKWebView *)webView:(WKWebView *)webView
    createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
               forNavigationAction:(WKNavigationAction *)action
                    windowFeatures:(WKWindowFeatures *)windowFeatures
{
    // a link meant for a new window opens here
    if ([action.request.URL.scheme.lowercaseString isEqualToString:@"https"])
        [webView loadRequest:action.request];
    return nil;
}

- (void)webView:(WKWebView *)webView didStartProvisionalNavigation:(WKNavigation *)navigation
{
    // the path says which step it is; the query, never logged, holds the request
    os_log(samlLog(), "loading %{public}@%{public}@", webView.URL.host ?: @"", webView.URL.path ?: @"");
    [self stage:SamlBrowser::Stage::Loading detail:QString::fromNSString(webView.URL.host ?: @"")];
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation
{
    if (!_done && !_fillStopped)
        [self setStatus:_notice];
    if (samePage(webView.URL, _finalUrl))
        [self checkCookies];
    [self tick];
}

- (void)showLoadError:(NSError *)error
{
    if (_done || error.code == NSURLErrorCancelled)
        return;
    // WebKit's own "interrupted by a policy change", from a cancelled navigation
    if ([error.domain isEqualToString:@"WebKitErrorDomain"] && error.code == 102)
        return;
    os_log(samlLog(), "load failed: %{public}@ %ld", error.domain, long(error.code));
    [self setStatus:QString(SamlBrowser::tr("The page could not be loaded: %1"))
                        .arg(QString::fromNSString(error.localizedDescription))
                        .toNSString()];
}

- (void)webView:(WKWebView *)webView
    didFailProvisionalNavigation:(WKNavigation *)navigation
                       withError:(NSError *)error
{
    [self showLoadError:error];
}

- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error
{
    [self showLoadError:error];
}

- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView
{
    if (!_done)
        [webView reload];
}

// Window

- (void)windowWillClose:(NSNotification *)notification
{
    if (_done)
        return;
    _done = YES;
    os_log(samlLog(), "sign-in window closed");
    if (_owner)
        _owner->reportClosed();
}

@end
