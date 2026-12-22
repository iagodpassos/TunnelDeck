#pragma once

#include "AppState.h"

#include <QJsonObject>
#include <QWidget>

class QScrollArea;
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

// What holds for every connection: whether credentials may come from
// 1Password and where its tool is, where the passwords kept on this
// computer are, what a click on the icon opens, the notifications, and the
// hosts that stay on the local network, and the license. A page of the main
// window.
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
    Ui::Switch *onePasswordSwitch() const { return m_opSwitch; }
    // the path of op and what was found, shown with the switch on
    QWidget *onePasswordDetails() const { return m_opDetails; }
    // the connections left without credentials while it is off
    QString onePasswordWarning() const;
    // where the passwords kept here are, and how the file stands
    QString secretsText() const;
    // on Linux: the keyring or the passwords file
    Ui::Segmented *secretsChoice() const { return m_vaultChoice; }
    Ui::Switch *notifySwitch(int kind) const;
    // what a click on the icon opens: 0 the window, 1 the quick panel; no
    // right one but on a Mac
    Ui::Segmented *clickChoice(bool right) const;

    // where this copy stands with its license, from the state
    void setLicense(const LicenseInfo &license);
    // brings the license into view
    void showLicense();
    QWidget *licenseCard() const;
    // what the license card says
    QString licenseText() const;
    Ui::Field *licenseField() const { return m_licenseField; }
    Ui::Button *addLicenseButton() const { return m_licenseAdd; }
    Ui::Button *removeLicenseButton() const { return m_licenseRemove; }
    // why the last license given was refused
    QString licenseRefusal() const;

    // the history of the connections: whether they are written down, for
    // how long (0: 3 months, 1: 6, 2: a year, 3: for ever), and erasing it
    Ui::Switch *historySwitch() const { return m_historyOn; }
    Ui::Switch *updateSwitch() const { return m_updateOn; }
    Ui::Text *updateState() const { return m_updateState; }
    Ui::Button *updateNowButton() const { return m_updateNow; }
    Ui::Button *updatePageButton() const { return m_updatePage; }
    Ui::Segmented *historyKeep() const { return m_historyKeep; }
    Ui::Button *historyEraseButton() const { return m_historyErase; }
    // what it says when the service could not be asked, or of a number of
    // months that is none of the choices
    QString historyNote() const;

protected:
    void showEvent(QShowEvent *event) override;

private:
    void fillHosts();
    void addHost();
    void removeHost(const QString &host);
    bool saveSettings(const QJsonObject &settings, Ui::Text *note);
    void fillOp();
    void fillLogin();
    void fillUpdate();
    void saveOp();
    void chooseOp();
    void setOnePassword(bool on);
    void fillSecrets();
    void chooseSecrets(int index);
    void openVault(int mode);
    void lockVault();
    void fillLicense();
    void addLicense(const QString &text);
    void openLicenseFile();
    void removeLicense();
    void fillHistory(const QJsonObject &result);
    void eraseHistory();

    SettingsStore *m_store;
    QJsonObject m_data;
    QJsonObject m_settings;

    Ui::FlowLayout *m_hostChips = nullptr;
    Ui::Text *m_noHosts = nullptr;
    Ui::Field *m_hostField = nullptr;
    Ui::Button *m_addHost = nullptr;
    Ui::Text *m_hostNote = nullptr;

    Ui::Switch *m_opSwitch = nullptr;
    QWidget *m_opDetails = nullptr;
    Ui::Text *m_opOff = nullptr;
    Ui::Text *m_opState = nullptr;
    Ui::Field *m_opField = nullptr;
    Ui::Text *m_opNote = nullptr;

    Ui::Text *m_vaultWhere = nullptr;
    QWidget *m_vaultChoiceRow = nullptr;
    Ui::Segmented *m_vaultChoice = nullptr;
    Ui::Text *m_vaultState = nullptr;
    Ui::Button *m_vaultCreate = nullptr;
    Ui::Button *m_vaultUnlock = nullptr;
    Ui::Button *m_vaultLock = nullptr;
    Ui::Button *m_vaultChange = nullptr;
    Ui::Text *m_vaultHint = nullptr;
    Ui::Text *m_vaultNote = nullptr;
    QList<Ui::Switch *> m_notify;
    QList<Ui::Segmented *> m_clicks;
    Ui::Switch *m_updateOn = nullptr;
    Ui::Text *m_updateState = nullptr;
    Ui::Button *m_updateNow = nullptr;
    Ui::Button *m_updatePage = nullptr;
    Ui::Card *m_loginCard = nullptr;
    Ui::Switch *m_login = nullptr;
    Ui::Text *m_loginNote = nullptr;
    Ui::Button *m_loginOpen = nullptr;

    Ui::Switch *m_historyOn = nullptr;
    Ui::Segmented *m_historyKeep = nullptr;
    Ui::Button *m_historyErase = nullptr;
    Ui::Text *m_historyNote = nullptr;

    QScrollArea *m_scroll = nullptr;
    LicenseInfo m_license;
    Ui::Card *m_licenseCard = nullptr;
    Ui::Text *m_licenseState = nullptr;
    Ui::Text *m_licenseWho = nullptr;
    Ui::Text *m_licenseMore = nullptr;
    Ui::Text *m_licenseProblem = nullptr;
    QWidget *m_licenseEntry = nullptr;
    Ui::Field *m_licenseField = nullptr;
    Ui::Button *m_licenseAdd = nullptr;
    Ui::Button *m_licenseBuy = nullptr;
    Ui::Button *m_licenseRemove = nullptr;
    Ui::Text *m_licenseNote = nullptr;
};
