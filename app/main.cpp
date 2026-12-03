#include "Backend.h"
#include "CodeDialog.h"
#include "PanelWindow.h"
#include "Platform.h"
#include "SamlLogin.h"
#include "TrayController.h"

#include <QApplication>
#include <QClipboard>
#include <QDir>
#include <QLockFile>
#include <QMessageBox>
#include <QPushButton>
#include <QStandardPaths>

namespace {

void showSignIn(const SamlResult &r)
{
    auto *box = new QMessageBox;
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setWindowTitle(QStringLiteral("TunnelDeck"));
    box->setTextFormat(Qt::PlainText);
    if (r.ok) {
        box->setIcon(QMessageBox::Information);
        box->setText(SamlLogin::tr("Signed in to %1.").arg(r.name));
        QString details = SamlLogin::tr("The session was saved for openconnect in:\n%1\n\n"
                                        "Gateway: %2\nCertificate: %3\n\n"
                                        "The file is deleted in %4 minutes, or when TunnelDeck quits.")
                              .arg(r.file, r.host, r.fingerprint)
                              .arg(SamlLogin::KeepMinutes);
        if (!r.message.isEmpty())
            details += QStringLiteral("\n\n") + r.message;
        box->setInformativeText(details);
        QPushButton *copy = box->addButton(SamlLogin::tr("Copy Path"), QMessageBox::ActionRole);
        QObject::connect(copy, &QPushButton::clicked, box,
                         [file = r.file] { QGuiApplication::clipboard()->setText(file); });
        box->addButton(QMessageBox::Ok);
    } else {
        box->setIcon(QMessageBox::Warning);
        box->setText(r.name.isEmpty() ? SamlLogin::tr("The sign-in failed.")
                                      : SamlLogin::tr("Signing in to %1 failed.").arg(r.name));
        box->setInformativeText(r.error);
        box->addButton(QMessageBox::Ok);
    }
    Platform::activate();
    // not open(): without a parent window there is nothing to be modal to
    box->show();
}

void showActionFailure(const QString &name, const QString &error)
{
    auto *box = new QMessageBox;
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setWindowTitle(QStringLiteral("TunnelDeck"));
    box->setTextFormat(Qt::PlainText);
    box->setIcon(QMessageBox::Warning);
    box->setText(QApplication::translate("main", "%1 could not be connected or disconnected.").arg(name));
    box->setInformativeText(error);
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
    SamlLogin signIn;
    CodePrompts codes;
    tray.setSignInAvailable(SamlLogin::isAvailable());
    QObject::connect(&tray, &TrayController::signInRequested, &signIn, [&](const QString &id) {
        signIn.start(id);
        tray.setSignInBusy(signIn.isBusy());
    });
    QObject::connect(&signIn, &SamlLogin::finished, &tray, [&](const SamlResult &result) {
        tray.setSignInBusy(false);
        showSignIn(result);
    });
    QObject::connect(&backend, &Backend::stateChanged, &tray, &TrayController::setState);
    QObject::connect(&backend, &Backend::stateChanged, &panel, &PanelWindow::setState);
    QObject::connect(&backend, &Backend::failed, &tray, &TrayController::setFailed);
    QObject::connect(&backend, &Backend::failed, &panel, &PanelWindow::setFailed);
    QObject::connect(&tray, &TrayController::refreshRequested, &backend, &Backend::refresh);
    QObject::connect(&panel, &PanelWindow::refreshRequested, &backend, &Backend::refresh);
    QObject::connect(&tray, &TrayController::panelRequested, &panel, &PanelWindow::present);
    QObject::connect(&tray, &TrayController::quitRequested, &app, &QApplication::quit);
    QObject::connect(&tray, &TrayController::connectRequested, &backend, &Backend::connectProfile);
    QObject::connect(&tray, &TrayController::disconnectRequested, &backend, &Backend::disconnectProfile);
    QObject::connect(&panel, &PanelWindow::connectRequested, &backend, &Backend::connectProfile);
    QObject::connect(&panel, &PanelWindow::disconnectRequested, &backend, &Backend::disconnectProfile);
    QObject::connect(&backend, &Backend::actionFailed, &app, &showActionFailure);
    QObject::connect(&backend, &Backend::stateChanged, &codes, &CodePrompts::setState);
    QObject::connect(&codes, &CodePrompts::answered, &backend, &Backend::answer);
    QObject::connect(&codes, &CodePrompts::cancelled, &backend, &Backend::disconnectProfile);
    QObject::connect(&tray, &TrayController::codeRequested, &codes, &CodePrompts::present);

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
