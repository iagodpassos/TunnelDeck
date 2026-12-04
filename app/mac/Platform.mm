#include "Platform.h"

#include <QGuiApplication>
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
