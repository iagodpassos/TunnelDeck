#pragma once

#include "AppState.h"
#include "ServiceInstaller.h"

#include <QWidget>

class QLabel;
class QListWidget;
class QPushButton;
class QTreeWidget;

// The main window: every connection, the service and what needs attention.
class PanelWindow : public QWidget
{
    Q_OBJECT

public:
    explicit PanelWindow(QWidget *parent = nullptr);

    // Shows the window in front of the other apps'.
    void present();

    static QString displayName(const ConnectionRow &row);

public slots:
    void setState(const AppState &state);
    void setFailed();

signals:
    void refreshRequested();

private:
    void installFinished(const QString &error);

    ServiceInstaller m_installer;
    QLabel *m_service;
    QPushButton *m_install;
    QTreeWidget *m_connections;
    QLabel *m_warningsTitle;
    QListWidget *m_warnings;
};
