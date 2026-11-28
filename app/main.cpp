#include "Backend.h"
#include "PanelWindow.h"
#include "Platform.h"
#include "TrayController.h"

#include <QApplication>
#include <QDir>
#include <QLockFile>
#include <QStandardPaths>

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("TunnelDeck"));
    QApplication::setApplicationVersion(QStringLiteral(TUNNELDECK_VERSION));
    Platform::becomeTrayApp();

    // a second instance would only add a second icon
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    QDir().mkpath(dir);
    QLockFile lock(dir + QStringLiteral("/app.lock"));
    lock.setStaleLockTime(0);
    if (!lock.tryLock() && lock.error() == QLockFile::LockFailedError) {
        qWarning("TunnelDeck is already running");
        return 0;
    }

    Backend backend;
    PanelWindow panel;
    TrayController tray;
    QObject::connect(&backend, &Backend::stateChanged, &tray, &TrayController::setState);
    QObject::connect(&backend, &Backend::stateChanged, &panel, &PanelWindow::setState);
    QObject::connect(&backend, &Backend::failed, &tray, &TrayController::setFailed);
    QObject::connect(&backend, &Backend::failed, &panel, &PanelWindow::setFailed);
    QObject::connect(&tray, &TrayController::refreshRequested, &backend, &Backend::refresh);
    QObject::connect(&panel, &PanelWindow::refreshRequested, &backend, &Backend::refresh);
    QObject::connect(&tray, &TrayController::panelRequested, &panel, &PanelWindow::present);
    QObject::connect(&tray, &TrayController::quitRequested, &app, &QApplication::quit);

    // GNOME has no tray without an extension: the window is the app there
    const bool hasTray = QSystemTrayIcon::isSystemTrayAvailable();
    QApplication::setQuitOnLastWindowClosed(!hasTray);
    if (hasTray)
        tray.show();
    else
        panel.present();

    backend.start();
    return QApplication::exec();
}
