#pragma once

// The few things Qt does not do for an app that lives in the tray.
namespace Platform {

// Keeps the app out of the Dock and the app switcher, whatever windows it
// opens.
void becomeTrayApp();

// Brings the app's windows to the front; an app without a Dock icon is not
// activated by opening one.
void activate();

} // namespace Platform
