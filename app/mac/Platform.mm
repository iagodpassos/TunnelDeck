#include "Platform.h"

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
