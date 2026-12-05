#pragma once

#include "AppState.h"
#include "QuickPanel.h"
#include "TrayIcon.h"

#include <QElapsedTimer>
#include <QMenu>
#include <QObject>
#include <QSystemTrayIcon>
#include <QTimer>

#include <optional>

// The tray icon, its menu and its quick panel.
//
// A click opens the quick panel; a right click, the menu. The menu only uses
// plain items: on Linux it is sent to the desktop over D-Bus, which knows
// nothing about custom widgets.
class TrayController : public QObject
{
    Q_OBJECT

public:
    explicit TrayController(QObject *parent = nullptr);

    void show();
    const QMenu &menu() const { return m_menu; }
    QuickPanel &panel() { return m_panel; }
    // what the icon shows, and how many are up
    TrayIcon::Kind kind() const { return m_kind; }

    // The icon's state: what needs the user first, then what went wrong,
    // what is under way, what is up.
    static TrayIcon::Kind kindOf(const std::optional<AppState> &state);

public slots:
    void setState(const AppState &state);
    void setFailed();
    // a notification, where the system has no center for them
    void showMessage(const QString &title, const QString &body);

signals:
    void refreshRequested();
    void panelRequested();
    void quitRequested();
    void connectRequested(const QString &profileId);
    void disconnectRequested(const QString &profileId);
    // to bring the code's window back
    void codeRequested(const QString &profileId);
    // to show the window of a sign-in under way
    void signInRequested(const QString &profileId);
    // the main window at a connection, or at the health page
    void connectionRequested(const QString &key);
    void healthRequested();
    void installRequested();
    void messageClicked();

private:
    // nullopt: the state could not be read
    void update(std::optional<AppState> state);
    void changed();
    void rebuild();
    void addConnection(const ConnectionRow &row);
    void activated(QSystemTrayIcon::ActivationReason reason);
    void menuWhenReleased();
    void released();
    void showMenu();
    void menuClosed();
    void togglePanel();
    void animate();

    QMenu m_menu;
    QSystemTrayIcon m_icon;
    QuickPanel m_panel;
    std::optional<AppState> m_state;
    bool m_failed = false;
    bool m_stale = false;
    bool m_menuOpen = false;
    // the mouse button that opens the menu, until it is up
    QTimer m_release;
    QElapsedTimer m_held;
    TrayIcon::Kind m_kind = TrayIcon::Kind::Idle;
    int m_count = 0;
    int m_frame = 0;
    QTimer m_frames;
};
