#include "Platform.h"

void Platform::becomeTrayApp() {}

#include <QWidget>

// the menu bar is in the window; the desktop has its own ways for the rest
void Platform::showInDock(bool) {}

void Platform::setHelpMenu(QMenu *) {}

void Platform::setWindowsMenu(QMenu *) {}

void Platform::activate() {}

void Platform::bringToFront(QWidget *window)
{
    window->setWindowState(window->windowState() & ~Qt::WindowMinimized);
    window->show();
    window->raise();
    window->activateWindow();
}

void *Platform::watchClicksElsewhere(std::function<void()>)
{
    return nullptr;
}

void Platform::stopWatching(void *) {}
