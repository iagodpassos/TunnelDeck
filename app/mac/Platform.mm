#include "Platform.h"

#include <QGuiApplication>
#include <QMenu>
#include <QWidget>

#import <AppKit/AppKit.h>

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
