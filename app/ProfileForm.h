#pragma once

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QTimer>
#include <QWidget>

class KeepUpEditor;
class QGridLayout;
class QLabel;
class QScrollArea;
class QVBoxLayout;
class SettingsStore;

namespace Ui {
class ActivityBar;
class Avatar;
class Button;
class Field;
class Segmented;
class Switch;
class Text;
} // namespace Ui

// One connection's configuration: what TunnelDeck keeps of it (its name,
// where its credentials are, what its kind needs) and, for a 1Password
// item, the names it gives its fields. Shown in the connection's
// Configuration tab, and for a new connection.
//
// Credentials kept on this computer are typed here: the password and the
// pre-shared key go to the keychain (or the passwords file) once the
// profile is saved, and are never shown again, only said to be there. A
// look at a 1Password item tells which fields were found and how many
// networks they hold, not what they hold. Changes are saved with Save; the
// connection uses them the next time it comes up.
class ProfileForm : public QWidget
{
    Q_OBJECT

public:
    explicit ProfileForm(SettingsStore *store, QWidget *parent = nullptr);

    // what SettingsStore::load() gave; what is being typed stays
    void setData(const QJsonObject &editable);
    // the profiles with a connection, which are not removed
    void setBusy(const QSet<QString> &ids);
    // without its own picture and name, under a page that has them
    void setHeadless(bool headless);

    // false if there is no such profile, and nothing is shown
    bool showProfile(const QString &id);
    void startNew(const QString &stack = QStringLiteral("openvpn"));
    // the profile shown; empty while a new one is drafted
    QString current() const { return m_replacing; }
    bool isDrafting() const { return m_drafting; }
    bool isDirty() const;
    // asks what to do with changes not saved; false: stay
    bool settle();

    // the form, as profiles.json has a profile
    QJsonObject draft() const;

    // "name", "vault", "item", "account", the kind's own ("server"...),
    // "alias:<field>" and, kept here, "local:<field>"
    Ui::Field *field(const QString &name) const { return m_fields.value(name); }
    // "1password" or "local"
    QString source() const { return m_local ? QStringLiteral("local") : QStringLiteral("1password"); }
    // null when there is nothing to choose
    Ui::Segmented *sourceChoice() const { return m_sourceChoice; }
    Ui::Segmented *ikeVersion() const { return m_ikeVersion; }
    // what Save gives the keychain: a field's new value, or null to forget it
    QJsonObject pendingSecrets() const;
    // shown beside a secret that is kept
    Ui::Button *forgetButton(const QString &field) const { return m_forgetButtons.value(field); }
    Ui::Switch *primarySwitch() const { return m_primary; }
    Ui::Switch *followSwitch() const { return m_follow; }
    KeepUpEditor *keepUpEditor() const { return m_keepUp; }
    Ui::Segmented *stackChoice() const { return m_stackChoice; }
    Ui::Button *saveButton() const { return m_save; }
    Ui::Button *discardButton() const { return m_discard; }
    Ui::Button *removeButton() const { return m_remove; }
    Ui::Button *checkButton() const { return m_check; }
    // for an OpenVPN connection whose credentials are a 1Password item:
    // what is known of the configuration attached to it, and what stores one
    Ui::Button *storeButton() const { return m_storeButton; }
    QString configurationText() const;
    // Attaches the configuration in `path` to the item, asking first
    // unless `confirmed`.
    void storeConfiguration(const QString &path, bool confirmed = false);
    QString status() const;
    QString checkText() const;
    // what the look at the item found for that field: "found", "missing",
    // "optional" or empty before any look
    QString mark(const QString &field) const { return m_marks.value(field); }

public slots:
    bool save();
    void discard();
    // asks first
    void removeCurrent();
    void check();

signals:
    void saved(const QString &id);
    void removed(const QString &id);
    // a new one given up
    void cancelled();

private:
    void build(const QJsonObject &profile, bool drafting);
    void clearForm();
    QGridLayout *addSection(const QString &title, const QString &intro = {});
    Ui::Field *addField(QGridLayout *grid, const QString &key, const QString &label, const QString &placeholder,
                        const QString &hint = {}, bool mono = false);
    void addItemFields(const QJsonArray &fields);
    void addLocalFields(const QJsonArray &fields);
    void setSource(bool local);
    // after the profile: the keychain may ask, the passwords file may need
    // its master password
    void saveSecrets(const QJsonObject &secrets);
    void secretsSaved(int token, const QJsonObject &result);
    void chooseOvpn();
    void chooseConfiguration();
    void ovpnStored(int token, const QJsonObject &result);
    void showConfiguration(const QJsonArray &attached, const QString &problem);
    void refuseConfiguration(const QString &why);
    void edited();
    void updateHeader();
    void checked(int token, const QJsonObject &result);
    void refuse(const QString &field, const QString &error);
    void clearProblems();
    void setStatus(const QString &text, int tone = -1);
    QString text(const QString &key) const;
    QStringList names() const;

    SettingsStore *m_store;
    QJsonObject m_data;
    QJsonArray m_profiles;
    QSet<QString> m_busy;
    bool m_headless = false;

    QString m_replacing;
    bool m_drafting = false;
    QString m_stack;
    QJsonObject m_original;
    QJsonObject m_baseline;
    int m_token = 0;
    int m_secretsToken = 0;
    bool m_savingSecrets = false;
    // a new one, said saved once its secrets are
    bool m_adding = false;
    bool m_local = false;
    // what each source held, to go back to while the form is shown
    QHash<QString, QJsonValue> m_kept;
    bool m_switching = false;
    // the secrets kept for the profile shown, and those to forget
    QSet<QString> m_stored;
    QSet<QString> m_forget;
    QHash<QString, Ui::Button *> m_forgetButtons;
    Ui::Segmented *m_sourceChoice = nullptr;
    Ui::Segmented *m_ikeVersion = nullptr;

    QScrollArea *m_scroll;
    QWidget *m_form = nullptr;
    QVBoxLayout *m_formLayout = nullptr;
    QHash<QString, Ui::Field *> m_fields;
    QHash<QString, Ui::Text *> m_notes;
    QHash<QString, QLabel *> m_markLabels;
    QHash<QString, QString> m_marks;
    Ui::Avatar *m_avatar = nullptr;
    Ui::Text *m_title = nullptr;
    Ui::Text *m_subtitle = nullptr;
    Ui::Segmented *m_stackChoice = nullptr;
    Ui::Switch *m_primary = nullptr;
    Ui::Switch *m_follow = nullptr;
    Ui::Switch *m_browserAgent = nullptr;
    KeepUpEditor *m_keepUp = nullptr;
    Ui::Button *m_check = nullptr;
    Ui::ActivityBar *m_checkBar = nullptr;
    Ui::Text *m_checkText = nullptr;
    Ui::Text *m_labels = nullptr;
    Ui::Text *m_configText = nullptr;
    Ui::Button *m_storeButton = nullptr;
    Ui::ActivityBar *m_storeBar = nullptr;
    int m_storeToken = 0;
    // where the item says the configuration was, before it held it
    QString m_formerFile;

    Ui::Text *m_status;
    Ui::Button *m_remove;
    Ui::Button *m_discard;
    Ui::Button *m_save;
    QTimer m_fade;
};
