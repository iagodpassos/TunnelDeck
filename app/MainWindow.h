#pragma once

#include "Activity.h"
#include "AppState.h"
#include "ServiceInstaller.h"

#include <QTimer>
#include <QWidget>

#include <optional>

class ConnectionList;
class ConnectionPage;
class HealthPage;
class QLineEdit;
class QStackedWidget;

namespace Ui {
class Button;
class Card;
class Dot;
class Text;
} // namespace Ui

// The main window: the connections down the side, the chosen one in full,
// and the health of the whole.
class MainWindow : public QWidget
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

    // Shows the window in front of the other apps'.
    void present();
    // `key` as Describe::key()
    void showConnection(const QString &key);
    void showHealth();

    ConnectionList *list() const { return m_list; }
    ConnectionPage *page() const { return m_page; }
    HealthPage *health() const { return m_health; }
    bool showsHealth() const;

public slots:
    void setState(const AppState &state);
    void setFailed();
    void installService();

signals:
    void refreshRequested();
    // the service was installed, and is on its way up
    void serviceInstalled();
    void connectRequested(const QString &profileId);
    void disconnectRequested(const QString &profileId);
    void codeRequested(const QString &profileId);
    void signInRequested(const QString &profileId);

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    // from the last state, as of now
    void render();
    void fillSide();
    void showChosen();
    void installFinished(const QString &error);

    ServiceInstaller m_installer;
    std::optional<AppState> m_state;
    bool m_failed = false;
    Activity m_activity;
    QTimer m_tick;

    QLineEdit *m_search;
    ConnectionList *m_list;
    Ui::Card *m_serviceRow;
    Ui::Dot *m_serviceDot;
    Ui::Text *m_serviceText;
    Ui::Button *m_serviceButton;
    Ui::Card *m_healthRow;
    Ui::Text *m_healthText;
    Ui::Dot *m_healthDot;

    QStackedWidget *m_stack;
    ConnectionPage *m_page;
    HealthPage *m_health;
    Ui::Text *m_empty;
};
