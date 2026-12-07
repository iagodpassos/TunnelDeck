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

// for now: the desktops each have their own way
void Platform::watchNetwork(std::function<void(bool)>) {}

Platform::LoginItem Platform::loginItem()
{
    return LoginItem::Unsupported;
}

QString Platform::setLoginItem(bool)
{
    return QStringLiteral("not supported here");
}

void Platform::showLoginItems() {}
