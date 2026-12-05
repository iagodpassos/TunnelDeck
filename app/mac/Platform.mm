#include "Platform.h"

#include <QCursor>
#include <QGuiApplication>
#include <QMenu>
#include <QRect>
#include <QWidget>

#import <AppKit/AppKit.h>

void Platform::becomeTrayApp()
{
    // LSUIElement already does this for the bundle; this covers running the
    // executable by itself.
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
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
    if (QGuiApplication::platformName() == QLatin1String("cocoa")) {
        NSView *view = (__bridge NSView *)reinterpret_cast<void *>(window->winId());
        [view.window orderFrontRegardless];
    }
    [NSApp activate];
}

bool Platform::mouseButtonsDown()
{
    return NSEvent.pressedMouseButtons != 0;
}

void Platform::popUpMenu(QMenu *menu, const QRect &anchor)
{
    NSMenu *native = menu->toNSMenu();
    if (!native || NSScreen.screens.count == 0) {
        menu->popup(anchor.isValid() ? anchor.bottomLeft() : QCursor::pos());
        return;
    }
    // Qt's global coordinates start at the top of the first screen; Cocoa's,
    // at its bottom
    const CGFloat height = NSScreen.screens.firstObject.frame.size.height;
    const NSPoint at = anchor.isValid() ? NSMakePoint(anchor.left(), height - anchor.top() - anchor.height())
                                        : NSEvent.mouseLocation;
    [native popUpMenuPositioningItem:nil atLocation:at inView:nil];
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
