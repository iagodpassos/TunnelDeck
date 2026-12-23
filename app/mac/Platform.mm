#include "Platform.h"

#include <QGuiApplication>
#include <QMenu>
#include <QWidget>

#import <AppKit/AppKit.h>
#import <Network/Network.h>
#import <ServiceManagement/ServiceManagement.h>

QColor Platform::trayColor()
{
    return Qt::black;
}

// Qt 6.12.0 closes a popup shown while the app is in the background as soon
// as the app comes forward, even its own: macOS does that only once a window
// is on the screen. On a Mac the panel floats instead, and goes away by hand.
Qt::WindowFlags Platform::trayPanelFlags()
{
    return Qt::Tool | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint;
}

void Platform::prepareTrayPanel(QWidget *) {}

bool Platform::placeByTray(QWidget *, QPoint)
{
    return false;
}

void Platform::becomeTrayApp()
{
    // LSUIElement already does this for the bundle; this covers running the
    // executable by itself.
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
}

namespace {

// not the offscreen tests, which have no NSApplication of their own
bool cocoa()
{
    return QGuiApplication::platformName() == QLatin1String("cocoa");
}

} // namespace

void Platform::showInDock(bool shown)
{
    if (!cocoa())
        return;
    const NSApplicationActivationPolicy policy
        = shown ? NSApplicationActivationPolicyRegular : NSApplicationActivationPolicyAccessory;
    if (NSApp.activationPolicy != policy)
        [NSApp setActivationPolicy:policy];
}

void Platform::setHelpMenu(QMenu *menu)
{
    if (cocoa())
        NSApp.helpMenu = menu->toNSMenu();
}

void Platform::setWindowsMenu(QMenu *menu)
{
    if (cocoa())
        NSApp.windowsMenu = menu->toNSMenu();
}

void Platform::activate()
{
    [NSApp activate];
}

void Platform::bringToFront(QWidget *window)
{
    window->setWindowState(window->windowState() & ~Qt::WindowMinimized);
    window->show();
    window->raise();
    window->activateWindow();
    // only Cocoa windows have an NSView (not those of the offscreen tests)
    if (cocoa()) {
        NSView *view = (__bridge NSView *)reinterpret_cast<void *>(window->winId());
        [view.window orderFrontRegardless];
    }
    [NSApp activate];
}

void *Platform::watchClicksElsewhere(std::function<void()> then)
{
    // only those over other apps reach it
    id monitor = [NSEvent addGlobalMonitorForEventsMatchingMask:NSEventMaskLeftMouseDown | NSEventMaskRightMouseDown
                                                                | NSEventMaskOtherMouseDown
                                                       handler:^(NSEvent *) { then(); }];
    return (__bridge_retained void *)monitor;
}

void Platform::stopWatching(void *watch)
{
    if (watch)
        [NSEvent removeMonitor:(__bridge_transfer id)watch];
}

void Platform::watchNetwork(std::function<void(bool online)> changed)
{
    // for the life of the app
    static nw_path_monitor_t monitor = nil;
    if (monitor)
        nw_path_monitor_cancel(monitor);
    monitor = nw_path_monitor_create();
    nw_path_monitor_set_queue(monitor, dispatch_get_main_queue());
    nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
        changed(nw_path_get_status(path) == nw_path_status_satisfied);
    });
    nw_path_monitor_start(monitor);
}

// the system's palette changes with the appearance
void Platform::watchColorScheme(std::function<void(bool)>) {}

namespace {

// Only the bundle, the one people open: not the executable by itself, nor
// the tests.
bool bundled()
{
    return cocoa() && [NSBundle.mainBundle.bundlePath hasSuffix:@".app"];
}

} // namespace

Platform::LoginItem Platform::loginItem()
{
    if (!bundled())
        return LoginItem::Unsupported;
    switch (SMAppService.mainAppService.status) {
    case SMAppServiceStatusEnabled:
        return LoginItem::On;
    case SMAppServiceStatusRequiresApproval:
        return LoginItem::NeedsApproval;
    case SMAppServiceStatusNotRegistered:
    case SMAppServiceStatusNotFound:
        return LoginItem::Off;
    }
    return LoginItem::Off;
}

QString Platform::setLoginItem(bool on)
{
    if (!bundled())
        return QStringLiteral("not an app bundle");
    NSError *error = nil;
    SMAppService *service = SMAppService.mainAppService;
    const BOOL done = on ? [service registerAndReturnError:&error] : [service unregisterAndReturnError:&error];
    if (done || !error)
        return {};
    return QString::fromNSString(error.localizedDescription);
}

void Platform::showLoginItems()
{
    [SMAppService openSystemSettingsLoginItems];
}

bool Platform::reducesMotion()
{
    return NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion;
}
