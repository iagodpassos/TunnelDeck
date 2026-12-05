#include "Platform.h"

void Platform::becomeTrayApp() {}

#include <QCursor>
#include <QGuiApplication>
#include <QMenu>
#include <QRect>
#include <QWidget>

void Platform::activate() {}

void Platform::bringToFront(QWidget *window)
{
    window->setWindowState(window->windowState() & ~Qt::WindowMinimized);
    window->show();
    window->raise();
    window->activateWindow();
}

bool Platform::mouseButtonsDown()
{
    return QGuiApplication::mouseButtons() != Qt::NoButton;
}

void Platform::popUpMenu(QMenu *menu, const QRect &anchor)
{
    menu->popup(anchor.isValid() ? anchor.bottomLeft() : QCursor::pos());
}

void *Platform::watchClicksElsewhere(std::function<void()>)
{
    return nullptr;
}

void Platform::stopWatching(void *) {}
