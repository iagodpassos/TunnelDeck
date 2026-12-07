#include "Backend.h"
#include "MainWindow.h"
#include "Notifier.h"
#include "Platform.h"
#include "Preferences.h"
#include "Reopen.h"
#include "SamlLogin.h"
#include "ServiceText.h"
#include "SettingsStore.h"
#include "Translations.h"
#include "TrayController.h"

#include <QApplication>
#include <QDir>
#include <QLockFile>
#include <QMessageBox>
#include <QStandardPaths>

namespace {

void showActionFailure(const QString &name, const QString &error)
{
    auto *box = new QMessageBox;
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setWindowTitle(QStringLiteral("TunnelDeck"));
    box->setTextFormat(Qt::PlainText);
    box->setIcon(QMessageBox::Warning);
    box->setText(QApplication::translate("main", "%1 could not be connected or disconnected.").arg(name));
    box->setInformativeText(ServiceText::translate(error));
    box->addButton(QMessageBox::Ok);
    Platform::activate();
    box->show();
}

} // namespace

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("TunnelDeck"));
    QApplication::setApplicationVersion(QStringLiteral(TUNNELDECK_VERSION));
    // to tell, later, that an update took this copy's place
    Reopen::remember();
    Translations::install();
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
    SettingsStore store;
    MainWindow panel(&store);
    TrayController tray;
    SamlLogin signIn;
    Notices notices;
    Notifier notifier;
    QObject::connect(&backend, &Backend::signInNeeded, &signIn, [&](const QString &id) {
        if (!SamlLogin::isAvailable())
            backend.signInFinished(id, QApplication::translate("main", "This system has no browser for the sign-in yet."));
        else if (!signIn.start(id))
            backend.signInFinished(id, QApplication::translate("main", "Another sign-in is under way: try again once it is over."));
    });
    QObject::connect(&signIn, &SamlLogin::stageChanged, &backend, &Backend::signInStage);
    QObject::connect(&signIn, &SamlLogin::finished, &backend, [&](const SamlResult &result) {
        if (!result.message.isEmpty())
            qInfo("TunnelDeck: the gateway of %s says: %s", qPrintable(result.name), qPrintable(result.message));
        backend.signInFinished(result.id, result.error);
    });
    // the sign-in's page shows in the window, at its connection
    signIn.setHosted(true);
    QObject::connect(&signIn, &SamlLogin::viewRequested, &panel,
                     [&](const QString &id) { panel.showSignIn(id, signIn.view()); });
    QObject::connect(&panel, &MainWindow::signInCancelled, &signIn, &SamlLogin::cancel);
    QObject::connect(&tray, &TrayController::signInRequested, &signIn, &SamlLogin::present);
    QObject::connect(&panel, &MainWindow::signInRequested, &signIn, &SamlLogin::present);
    QObject::connect(&backend, &Backend::stateChanged, &tray, &TrayController::setState);
    QObject::connect(&backend, &Backend::stateChanged, &panel, &MainWindow::setState);
    QObject::connect(&backend, &Backend::failed, &tray, &TrayController::setFailed);
    QObject::connect(&backend, &Backend::failed, &panel, &MainWindow::setFailed);
    QObject::connect(&tray, &TrayController::refreshRequested, &backend, &Backend::refresh);
    QObject::connect(&panel, &MainWindow::refreshRequested, &backend, &Backend::refresh);
    QObject::connect(&panel, &MainWindow::serviceInstalled, &backend, &Backend::expectService);
    QObject::connect(&tray, &TrayController::panelRequested, &panel, &MainWindow::present);
    QObject::connect(&tray, &TrayController::connectionRequested, &panel, [&panel](const QString &key) {
        panel.showConnection(key);
        panel.present();
    });
    QObject::connect(&tray, &TrayController::healthRequested, &panel, [&panel] {
        panel.showHealth();
        panel.present();
    });
    QObject::connect(&tray, &TrayController::installRequested, &panel, [&panel] {
        panel.showHealth();
        panel.present();
        panel.installService();
    });
    QObject::connect(&tray, &TrayController::quitRequested, &app, &QApplication::quit);
    QObject::connect(&panel, &MainWindow::quitRequested, &app, &QApplication::quit);
    QObject::connect(&tray, &TrayController::settingsRequested, &panel, [&panel] {
        panel.showSettings();
        panel.present();
    });
    // a profile added, renamed or removed shows everywhere at once
    QObject::connect(&store, &SettingsStore::changed, &backend, &Backend::refresh);
    QObject::connect(&tray, &TrayController::connectRequested, &backend, &Backend::connectProfile);
    QObject::connect(&tray, &TrayController::disconnectRequested, &backend, &Backend::disconnectProfile);
    QObject::connect(&panel, &MainWindow::connectRequested, &backend, &Backend::connectProfile);
    QObject::connect(&panel, &MainWindow::disconnectRequested, &backend, &Backend::disconnectProfile);
    QObject::connect(&backend, &Backend::actionFailed, &app, &showActionFailure);
    // the code goes in the connection's page, in the window
    QObject::connect(&panel, &MainWindow::codeAnswered, &backend, &Backend::answer);
    QObject::connect(&tray, &TrayController::codeRequested, &panel, &MainWindow::showCode);

    // what the user should hear of while looking elsewhere
    QObject::connect(&backend, &Backend::stateChanged, &notifier,
                     [&](const AppState &state) {
                         Notices::Changes changes = notices.update(state);
                         Preferences::filter(changes);
                         notifier.apply(changes);
                     });
    QObject::connect(&notifier, &Notifier::fallback, &tray, &TrayController::showMessage);
    QObject::connect(&tray, &TrayController::messageClicked, &notifier, &Notifier::fallbackClicked);
    QObject::connect(&notifier, &Notifier::clicked, &panel, [&](const QString &key, const QString &id, int action) {
        switch (Notice::Action(action)) {
        case Notice::Action::Code:
            panel.showCode(id);
            break;
        case Notice::Action::SignIn:
            signIn.present();
            break;
        case Notice::Action::Open:
            panel.showConnection(key);
            panel.present();
            break;
        }
    });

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
