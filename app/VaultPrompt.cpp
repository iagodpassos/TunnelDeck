#include "VaultPrompt.h"

#include "ServiceText.h"
#include "ui/Widgets.h"

#include <QHBoxLayout>
#include <QLineEdit>
#include <QVBoxLayout>

using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

// as the library asks
constexpr int Shortest = 8;

// one answer per request, whichever sheet asked
int tokens = 0;

Ui::Field *secretField(const QString &label)
{
    auto *field = new Ui::Field;
    field->edit()->setEchoMode(QLineEdit::Password);
    field->edit()->setAccessibleName(label);
    return field;
}

} // namespace

VaultPrompt::VaultPrompt(SettingsStore *store, Mode mode, QWidget *parent)
    : QDialog(parent)
    , m_store(store)
    , m_mode(mode)
{
    // a sheet on the window
    setWindowModality(Qt::WindowModal);
    setWindowFlag(Qt::Sheet);

    QString title;
    QString words;
    QString action;
    switch (mode) {
    case Mode::Create:
        title = tr("Choose a Master Password");
        words = tr("The passwords of the connections kept on this computer go in a file of TunnelDeck's own, "
                   "encrypted with this password. It cannot be recovered: forgotten, the passwords have to be "
                   "typed again.");
        action = tr("Create");
        break;
    case Mode::Unlock:
        title = tr("Unlock the Passwords File");
        words = tr("The passwords of the connections kept on this computer are encrypted with your master password. "
                   "The file stays open until TunnelDeck quits, or you lock it in Settings.");
        action = tr("Unlock");
        break;
    case Mode::Change:
        title = tr("Change the Master Password");
        words = tr("The passwords file is encrypted again with the new one. The old one no longer opens it.");
        action = tr("Change");
        break;
    }
    setWindowTitle(title);

    auto *heading = new Ui::Text(title, 1.15, QFont::DemiBold);
    auto *intro = new Ui::Text(words, 0.93, QFont::Normal, Ui::Text::Ink::Secondary);
    intro->setWordWrap(true);
    const QString first = mode == Mode::Unlock ? tr("Master password") : tr("New master password");
    m_password = secretField(first);
    auto *grid = new QGridLayout;
    grid->setHorizontalSpacing(10);
    grid->setVerticalSpacing(8);
    grid->setColumnStretch(1, 1);
    grid->addWidget(new Ui::Text(first, 1.0, QFont::Normal, Ui::Text::Ink::Secondary), 0, 0, Qt::AlignRight);
    grid->addWidget(m_password, 0, 1);
    if (mode != Mode::Unlock) {
        m_again = secretField(tr("The same again"));
        grid->addWidget(new Ui::Text(tr("The same again"), 1.0, QFont::Normal, Ui::Text::Ink::Secondary), 1, 0,
                        Qt::AlignRight);
        grid->addWidget(m_again, 1, 1);
        auto *hint = new Ui::Text(tr("At least %n character(s).", nullptr, Shortest), 0.88, QFont::Normal,
                                  Ui::Text::Ink::Faint);
        grid->addWidget(hint, 2, 1);
    }
    m_problem = new Ui::Text({}, 0.92);
    m_problem->setTone(Tone::Failed);
    m_problem->setWordWrap(true);
    m_problem->hide();
    m_bar = new Ui::ActivityBar;
    m_bar->hide();

    m_cancel = new Ui::Button(tr("Cancel"));
    connect(m_cancel, &QPushButton::clicked, this, &QDialog::reject);
    m_go = new Ui::Button(action, Ui::Button::Kind::Primary);
    m_go->setDefault(true);
    connect(m_go, &QPushButton::clicked, this, &VaultPrompt::go);
    auto *buttons = new QHBoxLayout;
    buttons->setSpacing(8);
    buttons->addWidget(m_bar, 1, Qt::AlignVCenter);
    buttons->addWidget(m_cancel);
    buttons->addWidget(m_go);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(22, 20, 22, 18);
    layout->setSpacing(12);
    layout->addWidget(heading);
    layout->addWidget(intro);
    layout->addLayout(grid);
    layout->addWidget(m_problem);
    layout->addSpacing(4);
    layout->addLayout(buttons);
    setMinimumWidth(440);

    connect(m_store, &SettingsStore::vaultDone, this, &VaultPrompt::answered);
    m_password->setFocus();
}

bool VaultPrompt::ask(SettingsStore *store, Mode mode, QWidget *parent)
{
    VaultPrompt prompt(store, mode, parent);
    return prompt.exec() == QDialog::Accepted;
}

QString VaultPrompt::problem() const
{
    return m_problem->isVisible() ? m_problem->text() : QString();
}

void VaultPrompt::go()
{
    if (m_busy)
        return;
    m_password->setProblem(false);
    if (m_again)
        m_again->setProblem(false);
    const QString password = m_password->text();
    if (m_mode != Mode::Unlock) {
        if (password.size() < Shortest) {
            m_password->setProblem(true);
            showProblem(tr("At least %n character(s).", nullptr, Shortest));
            return;
        }
        if (m_again->text() != password) {
            m_again->setProblem(true);
            showProblem(tr("The two are not the same."));
            return;
        }
    } else if (password.isEmpty()) {
        return;
    }
    m_busy = true;
    m_problem->hide();
    m_bar->show();
    m_go->setEnabled(false);
    m_password->setEnabled(false);
    if (m_again)
        m_again->setEnabled(false);
    const SettingsStore::VaultAction action = m_mode == Mode::Create ? SettingsStore::VaultAction::Create
        : m_mode == Mode::Unlock                                      ? SettingsStore::VaultAction::Unlock
                                                                      : SettingsStore::VaultAction::Change;
    m_token = ++tokens;
    m_store->vault(m_token, action, password);
}

void VaultPrompt::answered(int token, const QJsonObject &result)
{
    if (token != m_token || !m_busy)
        return;
    m_busy = false;
    m_bar->hide();
    m_go->setEnabled(true);
    m_password->setEnabled(true);
    if (m_again)
        m_again->setEnabled(true);
    if (result[u"ok"_s].toBool()) {
        m_password->setText({});
        if (m_again)
            m_again->setText({});
        accept();
        return;
    }
    const QString error = result[u"error"_s].toString();
    if (error == u"the master password is not the right one") {
        m_password->setProblem(true);
        m_password->edit()->selectAll();
        m_password->setFocus();
        showProblem(tr("That is not the master password."));
        return;
    }
    showProblem(ServiceText::translate(error));
}

void VaultPrompt::showProblem(const QString &text)
{
    m_problem->setText(text);
    m_problem->show();
}
