#pragma once

#include <QJsonObject>
#include <QWidget>

class SettingsStore;

namespace Ui {
class Button;
class Card;
class Field;
class FlowLayout;
class Segmented;
class Switch;
class Text;
} // namespace Ui

// What holds for every connection: where 1Password's tool is, what a click
// on the icon opens, the notifications, and the hosts that stay on the
// local network. A page of the main window.
class SettingsPage : public QWidget
{
    Q_OBJECT

public:
    explicit SettingsPage(SettingsStore *store, QWidget *parent = nullptr);

    // what SettingsStore::load() gave
    void setData(const QJsonObject &editable);

    Ui::Field *hostField() const { return m_hostField; }
    Ui::Button *addHostButton() const { return m_addHost; }
    QStringList hosts() const;
    Ui::Field *opField() const { return m_opField; }
    QString opText() const;
    Ui::Switch *notifySwitch(int kind) const;
    // what a click on the icon opens: 0 the window, 1 the quick panel; no
    // right one but on a Mac
    Ui::Segmented *clickChoice(bool right) const;

private:
    void fillHosts();
    void addHost();
    void removeHost(const QString &host);
    bool saveSettings(const QJsonObject &settings, Ui::Text *note);
    void fillOp();
    void fillLogin();
    void saveOp();
    void chooseOp();

    SettingsStore *m_store;
    QJsonObject m_data;
    QJsonObject m_settings;

    Ui::FlowLayout *m_hostChips = nullptr;
    Ui::Text *m_noHosts = nullptr;
    Ui::Field *m_hostField = nullptr;
    Ui::Button *m_addHost = nullptr;
    Ui::Text *m_hostNote = nullptr;

    Ui::Text *m_opState = nullptr;
    Ui::Field *m_opField = nullptr;
    Ui::Text *m_opNote = nullptr;
    QList<Ui::Switch *> m_notify;
    QList<Ui::Segmented *> m_clicks;
    Ui::Card *m_loginCard = nullptr;
    Ui::Switch *m_login = nullptr;
    Ui::Text *m_loginNote = nullptr;
    Ui::Button *m_loginOpen = nullptr;
};
