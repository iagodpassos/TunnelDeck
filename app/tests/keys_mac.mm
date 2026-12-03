// Keys for tst_saml, sent the way the system sends them, to a window that
// need not be the active one: the tests must not take the keyboard from
// whoever is typing.

#include <QString>

#import <AppKit/AppKit.h>

bool postCommandKey(const QString &windowTitle, const QString &key)
{
    for (NSWindow *window in NSApp.windows) {
        if (!window.visible || ![window.title isEqualToString:windowTitle.toNSString()])
            continue;
        NSEvent *event = [NSEvent keyEventWithType:NSEventTypeKeyDown
                                          location:NSZeroPoint
                                     modifierFlags:NSEventModifierFlagCommand
                                         timestamp:NSProcessInfo.processInfo.systemUptime
                                      windowNumber:window.windowNumber
                                           context:nil
                                        characters:key.toNSString()
                                charactersIgnoringModifiers:key.toNSString()
                                         isARepeat:NO
                                           keyCode:0];
        [NSApp postEvent:event atStart:NO];
        return true;
    }
    return false;
}
