#pragma once

#include <QHash>
#include <QJsonObject>
#include <QTimer>
#include <QWidget>

class QAbstractButton;
class QGridLayout;
class QMimeData;
class QVBoxLayout;
class SettingsStore;

namespace Ui {
class Avatar;
class Badge;
class Button;
class Card;
class CodeBlock;
class Field;
class FlowLayout;
class OptionGroup;
class Segmented;
class Steps;
class Text;
} // namespace Ui

// Adds a connection one question at a time, for someone who was handed a
// file, or an address and a password, and no list of networks: how the VPN
// came, the least it needs, what goes through it, and the program this
// computer may still lack. What it saves is a profile like any other, which
// the Configuration tab edits afterwards: its credentials on this computer
// or, with 1Password turned on in Settings, in an item of a vault.
class SetupAssistant : public QWidget
{
    Q_OBJECT

public:
    enum class Step { Start, Details, Traffic, Prepare };

    explicit SetupAssistant(SettingsStore *store, QWidget *parent = nullptr);

    // what the settings hold: the names taken
    void setData(const QJsonObject &editable);
    // back to the first question, with nothing filled in
    void restart();
    // something would be lost by leaving
    bool isDirty() const { return m_step != Step::Start; }
    // an OpenVPN configuration: dropped, chosen or opened from the Finder
    void offerFile(const QString &path);
    // "forti", "cisco" or "ipsec": someone with an address and a password
    void choose(const QString &kind);

    Step step() const { return m_step; }
    QString kind() const { return m_kind; }
    Ui::Field *field(const QString &name) const { return m_fields.value(name); }
    Ui::Button *continueButton() const { return m_continue; }
    Ui::Button *backButton() const { return m_back; }
    QAbstractButton *kindButton(const QString &kind) const { return m_kinds.value(kind); }
    Ui::Button *manualButton() const { return m_manual; }
    Ui::Button *againButton() const { return m_again; }
    Ui::OptionGroup *traffic() const { return m_traffic; }
    Ui::Avatar *preview() const { return m_avatar; }
    // where the credentials are: there only with 1Password turned on
    Ui::Segmented *source() const { return m_source; }
    bool usesItem() const { return m_op; }
    Ui::Button *checkButton() const { return m_check; }
    QString checkNote() const;
    // a step fades in after another, unless the person asked the system
    // for less motion; off for pictures of it
    void setAnimated(bool animated) { m_animated = animated; }
    QString title() const;
    // what a configuration that was read holds, in words
    QString note() const { return m_noteText; }
    // what keeps it from going on, as shown
    QString problem() const { return m_problemText; }
    // what the Terminal would run to install the program a kind needs
    static QString installScript(const QString &kind);
    static QString package(const QString &kind);
    // the one configuration being dragged, if that is what it is
    static QString configurationIn(const QMimeData *data);

public slots:
    void next();
    void back();

signals:
    // saved: the window shows the connection, and connects it unless its
    // program was only now installed and the service has yet to be told
    void finished(const QString &id, bool connectNow);
    void cancelled();
    // the form with every field instead
    void manualRequested();
    // a program the service does not know yet was found: it has to be told
    void toolFound();

protected:
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dragLeaveEvent(QDragLeaveEvent *event) override;
    void dropEvent(QDropEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    void go(Step step);
    // `keep` what was typed as the name: the same question, asked another way
    void buildDetails(bool keep = false);
    void describeDetails();
    void checkItem();
    void checked(int token, const QJsonObject &result);
    Ui::Field *addField(const QString &name, const QString &label, const QString &placeholder, const QString &hint = {},
                        bool secret = false);
    // `field` is where it is shown, when it is one field's
    void fail(const QString &text, const QString &field = {});
    void clearProblem();
    void fillPreview();
    bool checkDetails();
    QJsonObject profile() const;
    QJsonObject secrets() const;
    void save();
    // once the configuration is where the profile reads it from
    void saveProfile(QJsonObject p);
    void ovpnStored(int token, const QJsonObject &result);
    void toolsRead(const QJsonObject &result);
    void secretsSaved(int token, const QJsonObject &result);
    void chooseFile();
    void openTerminal();
    QString text(const QString &name) const;

    SettingsStore *m_store;
    QJsonObject m_data;
    Step m_step = Step::Start;
    QString m_kind;
    // of an OpenVPN configuration: where it is, and what was read of it
    QString m_file;
    QJsonObject m_inspected;
    QString m_noteText;
    QString m_problemText;

    Ui::Steps *m_steps;
    Ui::Badge *m_badge;
    Ui::Text *m_title;
    Ui::Text *m_subtitle;
    QWidget *m_pages[4] = {};
    QWidget *m_column;
    bool m_animated = true;

    QWidget *m_drop;
    QHash<QString, QAbstractButton *> m_kinds;

    Ui::Avatar *m_avatar;
    Ui::Text *m_previewName;
    Ui::Text *m_previewKind;
    QWidget *m_chips;
    Ui::FlowLayout *m_chipsLayout;
    Ui::Text *m_creds;
    Ui::Card *m_alert;
    Ui::Text *m_alertText;
    QGridLayout *m_grid;
    QHash<QString, Ui::Field *> m_fields;
    QHash<QString, Ui::Text *> m_problems;
    // rebuilt with the fields
    Ui::Segmented *m_source = nullptr;
    Ui::Button *m_check = nullptr;
    Ui::Text *m_checkText = nullptr;
    bool m_op = false;
    int m_checkToken = 0;
    // a configuration on its way to the item, and the profile that waits for it
    int m_storeToken = 0;
    QJsonObject m_storing;

    Ui::OptionGroup *m_traffic;
    Ui::Field *m_routes;
    Ui::Text *m_routesProblem;
    Ui::Text *m_routesItem;

    Ui::Text *m_prepareText;
    Ui::CodeBlock *m_command;
    Ui::Text *m_prepareNote;
    Ui::Button *m_terminal;
    Ui::Button *m_again;
    Ui::Button *m_anyway;
    // looks again by itself while the Terminal installs
    QTimer m_poll;
    bool m_quiet = false;

    Ui::Button *m_manual;
    Ui::Button *m_back;
    Ui::Button *m_cancel;
    Ui::Button *m_continue;
    bool m_waitingTools = false;
    bool m_wasMissing = false;
    int m_token = 0;
    QString m_savedId;
};
