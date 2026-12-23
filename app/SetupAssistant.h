#pragma once

#include <QHash>
#include <QJsonObject>
#include <QWidget>

class QMimeData;
class QStackedWidget;
class QVBoxLayout;
class SettingsStore;

namespace Ui {
class Button;
class Field;
class Segmented;
class Text;
} // namespace Ui

// Adds a connection one question at a time, for someone who was handed a
// file, or an address and a password, and no list of networks: how the VPN
// came, the least it needs, what goes through it, and the program this
// computer may still lack. What it saves is a profile like any other, kept
// on this computer, which the Configuration tab edits afterwards.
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
    Ui::Button *kindButton(const QString &kind) const { return m_kinds.value(kind); }
    Ui::Button *manualButton() const { return m_manual; }
    Ui::Button *againButton() const { return m_again; }
    Ui::Segmented *traffic() const { return m_traffic; }
    QString title() const;
    QString note() const;
    QString problem() const;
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
    void dropEvent(QDropEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    void go(Step step);
    void buildDetails();
    Ui::Field *addField(const QString &name, const QString &label, const QString &placeholder, const QString &hint = {},
                        bool secret = false);
    void fail(const QString &text);
    bool checkDetails();
    QJsonObject profile() const;
    void save();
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

    Ui::Text *m_title;
    Ui::Text *m_subtitle;
    QStackedWidget *m_pages;
    QWidget *m_details;
    QVBoxLayout *m_detailsLayout;
    QHash<QString, Ui::Field *> m_fields;
    QHash<QString, Ui::Button *> m_kinds;
    Ui::Text *m_note;
    Ui::Text *m_problem;
    Ui::Segmented *m_traffic;
    Ui::Text *m_trafficText;
    Ui::Field *m_routes;
    Ui::Text *m_prepareText;
    Ui::Text *m_command;
    Ui::Button *m_terminal;
    Ui::Button *m_again;
    Ui::Button *m_anyway;
    Ui::Button *m_manual;
    Ui::Button *m_back;
    Ui::Button *m_cancel;
    Ui::Button *m_continue;
    bool m_waitingTools = false;
    bool m_wasMissing = false;
    int m_token = 0;
    QString m_savedId;
};
