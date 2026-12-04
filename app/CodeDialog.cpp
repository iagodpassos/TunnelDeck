#include "CodeDialog.h"

#include "PanelWindow.h"
#include "Platform.h"

#include <QClipboard>
#include <QDateTime>
#include <QDialogButtonBox>
#include <QGuiApplication>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRegularExpressionValidator>
#include <QSet>
#include <QVBoxLayout>

#include <algorithm>

using namespace std::chrono_literals;

CodeDialog::CodeDialog(const QString &profileId, const QString &name, qint64 until, QWidget *parent)
    : QDialog(parent)
    , m_id(profileId)
    , m_until(until)
{
    setWindowTitle(tr("One-Time Code"));
    setAttribute(Qt::WA_DeleteOnClose);

    auto *title = new QLabel(tr("%1 asks for a one-time code.").arg(name));
    title->setTextFormat(Qt::PlainText);
    QFont bold = title->font();
    bold.setBold(true);
    title->setFont(bold);
    auto *hint = new QLabel(tr("Type the code sent to you, or shown by your authenticator app."));
    hint->setWordWrap(true);

    m_code = new QLineEdit;
    m_code->setValidator(new QRegularExpressionValidator(QRegularExpression(QStringLiteral("[A-Za-z0-9]{0,16}")), m_code));
    m_code->setPlaceholderText(tr("Code"));
    m_left = new QLabel;

    auto *buttons = new QDialogButtonBox;
    QPushButton *pasteButton = buttons->addButton(tr("Paste"), QDialogButtonBox::ActionRole);
    m_send = buttons->addButton(tr("Send"), QDialogButtonBox::AcceptRole);
    buttons->addButton(QDialogButtonBox::Cancel)->setText(tr("Cancel Connection"));
    m_send->setDefault(true);
    m_send->setEnabled(false);

    auto *layout = new QVBoxLayout(this);
    layout->addWidget(title);
    layout->addWidget(hint);
    layout->addWidget(m_code);
    layout->addWidget(m_left);
    layout->addWidget(buttons);

    connect(m_code, &QLineEdit::textChanged, this,
            [this] { m_send->setEnabled(!m_sent && acceptable(m_code->text()) && m_until > QDateTime::currentSecsSinceEpoch()); });
    connect(pasteButton, &QPushButton::clicked, this, &CodeDialog::paste);
    connect(buttons, &QDialogButtonBox::accepted, this, &CodeDialog::send);
    connect(buttons, &QDialogButtonBox::rejected, this, &CodeDialog::reject);
    connect(&m_timer, &QTimer::timeout, this, &CodeDialog::tick);
    m_timer.start(1s);
    tick();
}

QString CodeDialog::clean(const QString &text)
{
    QString code = text;
    code.removeIf([](QChar c) { return c.isSpace() || c == u'-'; });
    return code;
}

bool CodeDialog::acceptable(const QString &code)
{
    return code.size() >= 4 && code.size() <= 16
        && std::all_of(code.begin(), code.end(), [](QChar c) { return c.unicode() < 128 && c.isLetterOrNumber(); });
}

void CodeDialog::tick()
{
    const qint64 left = m_until - QDateTime::currentSecsSinceEpoch();
    if (m_sent)
        return;
    if (left <= 0) {
        m_left->setText(tr("The time to give the code ran out."));
        m_send->setEnabled(false);
        m_code->setEnabled(false);
        m_timer.stop();
        return;
    }
    m_left->setText(tr("%n second(s) left", nullptr, int(left)));
}

void CodeDialog::paste()
{
    const QString code = clean(QGuiApplication::clipboard()->text()).left(16);
    m_code->setText(code);
    m_code->setFocus();
    if (acceptable(code) && m_send->isEnabled())
        send();
}

void CodeDialog::send()
{
    const QString code = clean(m_code->text());
    if (m_sent || !acceptable(code) || !m_send->isEnabled())
        return;
    m_sent = true;
    m_send->setEnabled(false);
    m_code->setEnabled(false);
    m_left->setText(tr("Sending…"));
    emit answered(m_id, code);
}

void CodeDialog::reject()
{
    // once sent, closing only hides what is left to see
    if (!m_sent)
        emit cancelled(m_id);
    QDialog::reject();
}

CodePrompts::CodePrompts(QObject *parent)
    : QObject(parent)
{
}

CodePrompts::~CodePrompts()
{
    for (const QPointer<CodeDialog> &d : std::as_const(m_dialogs)) {
        if (d) {
            d->disconnect(this);
            delete d.data();
        }
    }
}

CodeDialog *CodePrompts::dialog(const QString &profileId) const
{
    return m_dialogs.value(profileId).data();
}

void CodePrompts::setState(const AppState &state)
{
    QSet<QString> waiting;
    for (const ConnectionRow &row : state.profiles) {
        if (!row.needsCode())
            continue;
        waiting.insert(row.id);
        CodeDialog *open = dialog(row.id);
        // the gateway asks again: a new window, for a new code
        if (open && open->until() == row.codeUntil)
            continue;
        close(row.id);
        auto *d = new CodeDialog(row.id, PanelWindow::displayName(row), row.codeUntil);
        connect(d, &CodeDialog::answered, this, &CodePrompts::answered);
        connect(d, &CodeDialog::cancelled, this, &CodePrompts::cancelled);
        m_dialogs.insert(row.id, d);
        present(row.id);
    }
    for (const QString &id : m_dialogs.keys()) {
        if (!waiting.contains(id))
            close(id);
    }
}

void CodePrompts::present(const QString &profileId)
{
    CodeDialog *d = dialog(profileId);
    if (!d)
        return;
    // it comes when the gateway asks, whatever app is in front then
    Platform::bringToFront(d);
}

void CodePrompts::close(const QString &profileId)
{
    const QPointer<CodeDialog> d = m_dialogs.take(profileId);
    if (!d)
        return;
    // not a cancellation: the connection moved on
    d->disconnect(this);
    d->deleteLater();
}
