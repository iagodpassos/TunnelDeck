#pragma once

#include "AppState.h"

#include <QMenu>
#include <QObject>
#include <QSystemTrayIcon>

#include <optional>

// The tray icon and its menu.
//
// The menu only uses plain items: on Linux it is sent to the desktop over
// D-Bus, which knows nothing about custom widgets.
class TrayController : public QObject
{
    Q_OBJECT

public:
    explicit TrayController(QObject *parent = nullptr);

    void show();
    const QMenu &menu() const { return m_menu; }

public slots:
    void setState(const AppState &state);
    void setFailed();

signals:
    void refreshRequested();
    void panelRequested();
    void quitRequested();

private:
    // nullopt: the state could not be read
    void update(std::optional<AppState> state);
    void rebuild();
    void addConnection(const ConnectionRow &row);

    QMenu m_menu;
    QSystemTrayIcon m_icon;
    std::optional<AppState> m_state;
    bool m_failed = false;
    bool m_stale = false;
};
