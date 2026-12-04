#include "Platform.h"

void Platform::becomeTrayApp() {}

#include <QWidget>

void Platform::activate() {}

void Platform::bringToFront(QWidget *window)
{
    window->setWindowState(window->windowState() & ~Qt::WindowMinimized);
    window->show();
    window->raise();
    window->activateWindow();
}
