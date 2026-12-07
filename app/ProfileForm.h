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
// where its credentials are in 1Password, what its kind needs) and the
// names the item gives its fields. Shown in the connection's Configuration
// tab, and for a new connection.
//
// Never a secret: a look at the item tells which fields were found and how
// many networks they hold, not what they hold. Changes are saved with
// Save; the connection uses them the next time it comes up.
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

    // "name", "vault", "item", "account", the kind's own ("server"...) and
    // "alias:<field>"
    Ui::Field *field(const QString &name) const { return m_fields.value(name); }
    Ui::Switch *primarySwitch() const { return m_primary; }
    KeepUpEditor *keepUpEditor() const { return m_keepUp; }
    Ui::Segmented *stackChoice() const { return m_stackChoice; }
    Ui::Button *saveButton() const { return m_save; }
    Ui::Button *discardButton() const { return m_discard; }
    Ui::Button *removeButton() const { return m_remove; }
    Ui::Button *checkButton() const { return m_check; }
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
    void chooseOvpn();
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
    Ui::Switch *m_browserAgent = nullptr;
    KeepUpEditor *m_keepUp = nullptr;
    Ui::Button *m_check = nullptr;
    Ui::ActivityBar *m_checkBar = nullptr;
    Ui::Text *m_checkText = nullptr;
    Ui::Text *m_labels = nullptr;

    Ui::Text *m_status;
    Ui::Button *m_remove;
    Ui::Button *m_discard;
    Ui::Button *m_save;
    QTimer m_fade;
};
