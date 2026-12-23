#pragma once

#include "Activity.h"
#include "AppState.h"
#include "ConnectionPage.h"
#include "ServiceInstaller.h"

#include <QHash>
#include <QJsonObject>
#include <QTimer>
#include <QWidget>

#include <optional>

class ConnectionList;
class HealthPage;
class NavItem;
class ProfileForm;
class QAction;
class HistoryPage;
class QLineEdit;
class QMenu;
class QMenuBar;
class QStackedWidget;
class SettingsPage;
class SettingsStore;
class SetupAssistant;
class UpdateStrip;

namespace Ui {
class Badge;
class Button;
class Card;
class Text;
} // namespace Ui

// TunnelDeck's one window: the connections down the side, with History,
// Diagnostics, Settings and New Connection under them, and what was chosen
// in full beside them. Nothing opens a window of its own: questions come as
// sheets, and the rest takes the place of what was shown.
//
// While it is open, TunnelDeck is in the Dock and has the menu bar, whose
// Help menu finds any item, connections included.
class MainWindow : public QWidget
{
    Q_OBJECT

public:
    enum class View { Empty, Connection, Health, Settings, New, History, Assistant };

    explicit MainWindow(SettingsStore *store, QWidget *parent = nullptr);

    // Shows the window in front of the other apps'.
    void present();
    // `key` as Describe::key()
    void showConnection(const QString &key, std::optional<ConnectionPage::Tab> tab = std::nullopt);
    void showHealth();
    void showHistory();
    void showSettings();
    void showNew();
    // one question at a time; showNew() is the form with every field
    void showAssistant();
    // an OpenVPN configuration dropped on the window or opened from outside
    void openFile(const QString &path);
    // the connection waiting for a code, in front, with the field ready
    void showCode(const QString &profileId);
    // the passwords file needs its master password (or to be made) before
    // the connection can read its secrets: asks, then connects it
    void unlockToConnect(const QString &profileId, bool missing);
    // the sign-in's page, at its connection, in front
    void showSignIn(const QString &profileId, QWidget *view);
    View view() const { return m_view; }
    bool showsHealth() const { return m_view == View::Health; }

    ConnectionList *list() const { return m_list; }
    ConnectionPage *page() const { return m_page; }
    HealthPage *health() const { return m_health; }
    HistoryPage *history() const { return m_history; }
    SettingsPage *settings() const { return m_settings; }
    // the Configuration tab's, and the new connection's
    ProfileForm *configuration() const { return m_configuration; }
    ProfileForm *newConnection() const { return m_new; }
    SetupAssistant *assistant() const { return m_assistant; }
    QMenuBar *menuBar() const { return m_menuBar; }
    // what the band over the pages says, when something needs doing
    QString banner() const;
    UpdateStrip *update() const { return m_update; }
    // the Diagnostics item at the foot of the side: its words and its badge
    QString healthSummary() const;
    QString healthBadge() const;

public slots:
    void setState(const AppState &state);
    void setFailed();
    // the digest of the certificate a failure says is not trusted, if the
    // profile keeps its own fields and so can be told to trust it
    QString untrustedCertificate(const QString &profileId) const;
    // writes it in the profile and connects again
    void trustCertificate(const QString &profileId, const QString &digest);
    void installService();
    // profiles.json again, for the settings and the forms
    void reloadSettings();

signals:
    void refreshRequested();
    // the service was installed, and is on its way up
    void serviceInstalled();
    void connectRequested(const QString &profileId);
    void disconnectRequested(const QString &profileId);
    void codeAnswered(const QString &profileId, const QString &code);
    void signInRequested(const QString &profileId);
    void signInCancelled(const QString &profileId);
    void keepUpStopped(const QString &profileId);
    void quitRequested();

protected:
    void showEvent(QShowEvent *event) override;
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dropEvent(QDropEvent *event) override;
    void hideEvent(QHideEvent *event) override;
    void closeEvent(QCloseEvent *event) override;

private:
    void buildMenus();
    void updateMenus();
    void fillConnectionsMenu();
    // from the last state, as of now
    void render();
    void fillSide();
    void fillBanner();
    void choose(const QString &key);
    void showChosen();
    void setView(View view);
    // asks about changes not saved before showing something else; false: stay
    bool leave();
    // a form with changes not saved is shown
    bool editing() const;
    // shows a code just asked for, unless the user is in the middle of an edit
    void offerCodes();
    void ensureData();
    void loadConfiguration();
    void installFinished(const QString &error);
    void toggleConnection();
    void about();
    const ConnectionRow *shownRow() const;

    SettingsStore *m_store;
    ServiceInstaller m_installer;
    std::optional<AppState> m_state;
    bool m_failed = false;
    Activity m_activity;
    QTimer m_tick;
    View m_view = View::Empty;
    // the connection shown, or last shown
    QString m_shownKey;
    // a profile just added, to show once the state has it
    QString m_pendingSelect;
    // the codes already asked for: profile, deadline
    QHash<QString, qint64> m_codesAsked;
    QJsonObject m_data;
    bool m_dataRead = false;
    bool m_unlocking = false;
    QString m_loadProblem;

    QLineEdit *m_search;
    ConnectionList *m_list;
    NavItem *m_historyItem;
    NavItem *m_healthItem;
    NavItem *m_settingsItem;
    NavItem *m_newItem;

    Ui::Card *m_banner;
    Ui::Text *m_bannerText;
    Ui::Button *m_bannerButton;
    QString m_bannerAction;
    UpdateStrip *m_update;

    QStackedWidget *m_stack;
    QWidget *m_empty;
    Ui::Text *m_emptyText;
    Ui::Button *m_emptyAdd;
    Ui::Badge *m_emptyBadge;
    Ui::Text *m_emptyHint;
    Ui::Text *m_emptyDrop;
    ConnectionPage *m_page;
    ProfileForm *m_configuration;
    HealthPage *m_health;
    HistoryPage *m_history;
    SettingsPage *m_settings;
    ProfileForm *m_new;
    SetupAssistant *m_assistant;
    // the certificates asked about already, by profile
    QHash<QString, QString> m_trustAsked;
    void offerTrust();

    QMenuBar *m_menuBar;
    QMenu *m_connectionsMenu;
    QMenu *m_windowMenu;
    QMenu *m_helpMenu;
    QString m_connectionsShown;
    QAction *m_toggle;
    QAction *m_code;
    QAction *m_signIn;
    QAction *m_copyRoutes;
    QAction *m_copyStatus;
    QAction *m_remove;
    QList<QAction *> m_tabs;
};
