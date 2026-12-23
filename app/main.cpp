#include "AppLink.h"
#include "Backend.h"
#include "KeepUp.h"
#include "MainWindow.h"
#include "Notifier.h"
#include "Platform.h"
#include "Preferences.h"
#include "Reopen.h"
#include "SamlLogin.h"
#include "ServiceText.h"
#include "SettingsStore.h"
#include "StaleFailures.h"
#include "StarPrompt.h"
#include "UpdateCheck.h"
#include "Translations.h"
#include "TrayController.h"
#include "ui/Theme.h"

#include <QApplication>
#include <QFileOpenEvent>
#include <QIcon>
#include <QDir>
#include <QJsonArray>
#include <QLockFile>
#include <QMessageBox>
#include <QPalette>
#include <QStandardPaths>

#include <functional>

#include <optional>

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

// The hours of the profiles that have them.
QHash<QString, KeepUpHours> keptUp(SettingsStore &store)
{
    QHash<QString, KeepUpHours> hours;
    const QJsonObject data = store.load();
    for (const QJsonValue v : data[QStringLiteral("profiles")].toArray()) {
        const QJsonObject p = v.toObject();
        if (const auto h = KeepUpHours::fromJson(p[QStringLiteral("keep_up")].toObject()))
            hours.insert(p[QStringLiteral("id")].toString(), *h);
    }
    return hours;
}

// The files the system hands the app to open.
class FileOpener : public QObject
{
public:
    explicit FileOpener(std::function<void(const QString &)> open) : m_open(std::move(open)) {}

protected:
    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (event->type() == QEvent::FileOpen) {
            const QString path = static_cast<QFileOpenEvent *>(event)->file();
            if (!path.isEmpty())
                m_open(path);
            return true;
        }
        return QObject::eventFilter(watched, event);
    }

private:
    std::function<void(const QString &)> m_open;
};

} // namespace

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("TunnelDeck"));
    QApplication::setApplicationVersion(QStringLiteral(TUNNELDECK_VERSION));
#ifndef Q_OS_MACOS
    // the Mac takes the bundle's, with its own touch
    QApplication::setWindowIcon(QIcon(QStringLiteral(":/icon/tunneldeck.svg")));
    // the desktop file installed with it: the desktop shows its name and
    // icon for the windows and the notifications
    QGuiApplication::setDesktopFileName(QStringLiteral("io.github.iagodpassos.tunneldeck"));
#endif
    // to tell, later, that an update took this copy's place
    Reopen::remember();
    Translations::install();
    Platform::becomeTrayApp();
    // GNOME asks for dark through its portal but gives Qt a light palette:
    // this one, then, and the one Qt had back when it asks for light again.
    // Where the palette already follows (Plasma, the Mac) nothing changes.
    Platform::watchColorScheme([given = std::optional<QPalette>()](bool dark) mutable {
        if (dark && !given && !Theme::isDark(nullptr)) {
            given = QApplication::palette();
            QApplication::setPalette(Theme::palette(true));
        } else if (!dark && given) {
            QApplication::setPalette(*given);
            given.reset();
        }
    });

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
    // a configuration opened from the Finder, or dropped on the Dock icon
    FileOpener opener([&panel](const QString &path) { panel.openFile(path); });
    app.installEventFilter(&opener);
    TrayController tray;
    SamlLogin signIn;
    Notices notices;
    Notifier notifier;
    KeepUp keepUp;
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
    // left alone in its hours, before the cancelled sign-in reports
    QObject::connect(&panel, &MainWindow::signInCancelled, &keepUp, &KeepUp::userDisconnected);
    QObject::connect(&panel, &MainWindow::signInCancelled, &signIn, &SamlLogin::cancel);
    QObject::connect(&tray, &TrayController::signInRequested, &signIn, &SamlLogin::present);
    QObject::connect(&panel, &MainWindow::signInRequested, &signIn, &SamlLogin::present);
    // the state goes through KeepUp, which marks what it does for each
    QObject::connect(&backend, &Backend::stateChanged, &keepUp, &KeepUp::setState);
    QObject::connect(&keepUp, &KeepUp::stateChanged, &tray, &TrayController::setState);
    QObject::connect(&keepUp, &KeepUp::stateChanged, &panel, &MainWindow::setState);
    // the request for a star counts the use and waits for a quiet moment
    QObject::connect(&keepUp, &KeepUp::stateChanged, StarPrompt::instance(), &StarPrompt::setState);
    QObject::connect(&backend, &Backend::failed, StarPrompt::instance(), &StarPrompt::setFailed);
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
    // what was cleaned goes from the list
    QObject::connect(&store, &SettingsStore::cleaned, &backend, &Backend::refresh);
    // what the user does comes first: KeepUp hears of it before the state
    // that follows
    QObject::connect(&tray, &TrayController::connectRequested, &keepUp, &KeepUp::userConnected);
    QObject::connect(&tray, &TrayController::disconnectRequested, &keepUp, &KeepUp::userDisconnected);
    QObject::connect(&panel, &MainWindow::connectRequested, &keepUp, &KeepUp::userConnected);
    QObject::connect(&panel, &MainWindow::disconnectRequested, &keepUp, &KeepUp::userDisconnected);
    QObject::connect(&panel, &MainWindow::keepUpStopped, &keepUp, &KeepUp::stop);
    // tunneldeckctl connects through the app what signs in in its browser,
    // as if the user pressed Connect
    AppLink link;
    link.listen(AppLink::defaultPath());
    QObject::connect(&link, &AppLink::connectRequested, &keepUp, &KeepUp::userConnected);
    QObject::connect(&link, &AppLink::connectRequested, &backend, &Backend::connectProfile);
    QObject::connect(&signIn, &SamlLogin::stageChanged, &link, &AppLink::stage);
    QObject::connect(&backend, &Backend::connectEnded, &link, &AppLink::finished);
    QObject::connect(&tray, &TrayController::connectRequested, &backend, &Backend::connectProfile);
    QObject::connect(&tray, &TrayController::disconnectRequested, &backend, &Backend::disconnectProfile);
    QObject::connect(&panel, &MainWindow::connectRequested, &backend, &Backend::connectProfile);
    QObject::connect(&panel, &MainWindow::disconnectRequested, &backend, &Backend::disconnectProfile);

    // connected again in their hours, should they drop
    const auto loadHours = [&] {
        keepUp.setHours(keptUp(store));
        backend.setKeptUp(keepUp.ids());
    };
    loadHours();
    QObject::connect(&store, &SettingsStore::changed, &keepUp, loadHours);
    QObject::connect(&keepUp, &KeepUp::connectRequested, &backend, &Backend::connectQuietly);
    QObject::connect(&backend, &Backend::connectFailed, &keepUp, &KeepUp::attemptFailed);
    // a failure nobody came back to goes on its own, hours later
    StaleFailures stale;
    QObject::connect(&keepUp, &KeepUp::stateChanged, &stale, &StaleFailures::setState);
    // later: the state it came with goes to everyone first; and, like the
    // Dismiss button, left alone until its hours end
    QObject::connect(&stale, &StaleFailures::dismissRequested, &keepUp, &KeepUp::userDisconnected,
                     Qt::QueuedConnection);
    QObject::connect(&stale, &StaleFailures::dismissRequested, &backend, &Backend::disconnectProfile,
                     Qt::QueuedConnection);
    // later: the failure is told to everyone before the sheet waits for the user
    QObject::connect(&backend, &Backend::vaultNeeded, &panel, &MainWindow::unlockToConnect, Qt::QueuedConnection);
    Platform::watchNetwork([&keepUp](bool online) { keepUp.setOnline(online); });
    QObject::connect(&backend, &Backend::actionFailed, &app, &showActionFailure);
    // the code goes in the connection's page, in the window
    QObject::connect(&panel, &MainWindow::codeAnswered, &backend, &Backend::answer);
    QObject::connect(&tray, &TrayController::codeRequested, &panel, &MainWindow::showCode);

    // what the user should hear of while looking elsewhere
    QObject::connect(&keepUp, &KeepUp::stateChanged, &notifier,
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
    const bool hasTray = TrayController::isAvailable();
    QApplication::setQuitOnLastWindowClosed(!hasTray);
    if (hasTray)
        tray.show();
    else
        panel.present();

    // opened at login from the first start on, which the user can undo in
    // the settings or the system's
    if (!Preferences::loginItemOffered() && Platform::loginItem() != Platform::LoginItem::Unsupported) {
        if (Platform::loginItem() == Platform::LoginItem::Off) {
            const QString error = Platform::setLoginItem(true);
            if (!error.isEmpty())
                qWarning("TunnelDeck: could not be added to the login items: %s", qPrintable(error));
        }
        Preferences::setLoginItemOffered();
    }

    backend.start();
    // whether a newer version came out, once a day, if the user turned it on
    UpdateCheck::instance()->start();
    return QApplication::exec();
}
