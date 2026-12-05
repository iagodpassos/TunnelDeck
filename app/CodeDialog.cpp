#include "CodeDialog.h"

#include "Describe.h"
#include "Platform.h"

#include "ui/Widgets.h"

#include <QClipboard>
#include <QPainter>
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

namespace {

// The field the code goes in, large, with the accent around it.
class FieldBox : public QWidget
{
public:
    using QWidget::QWidget;

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        const bool dark = Theme::isDark(this);
        const Theme::Surfaces &s = Theme::surfaces(dark);
        QColor glow = Ui::accent(this);
        glow.setAlphaF(0.18f);
        const QRectF r = QRectF(rect()).adjusted(3, 3, -3, -3);
        p.setPen(QPen(glow, 4));
        p.setBrush(s.sunken);
        p.drawRoundedRect(r, 11, 11);
        QColor edge = Ui::accent(this);
        edge.setAlphaF(0.8f);
        p.setPen(QPen(edge, 1.6));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(r, 11, 11);
    }
};

// The bottom of the window, a shade apart.
class Footer : public QWidget
{
public:
    using QWidget::QWidget;

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        const Theme::Surfaces &s = Theme::surfaces(Theme::isDark(this));
        p.fillRect(rect(), s.sidebar);
        p.fillRect(QRect(0, 0, width(), 1), s.line);
    }
};

} // namespace

CodeDialog::CodeDialog(const QString &profileId, const QString &name, qint64 until, const QString &initials,
                       const QString &key, QWidget *parent)
    : QDialog(parent)
    , m_id(profileId)
    , m_until(until)
    , m_total(qMax<qint64>(1, until - QDateTime::currentSecsSinceEpoch()))
{
    setWindowTitle(tr("One-Time Code"));
    setAttribute(Qt::WA_DeleteOnClose);
    setMinimumWidth(440);

    auto *avatar = new Ui::Avatar(36);
    avatar->set(initials.isEmpty() ? Theme::initials(name) : initials, key.isEmpty() ? profileId : key);
    auto *title = new Ui::Text(tr("%1 asks for a one-time code").arg(name), 1.12, QFont::DemiBold);
    title->setWordWrap(true);
    auto *hint = new Ui::Text(tr("Type the code sent to you, or shown by your authenticator app."), 0.95, QFont::Normal,
                              Ui::Text::Ink::Secondary);
    hint->setWordWrap(true);
    m_ring = new Ui::Ring(50);
    auto *words = new QVBoxLayout;
    words->setSpacing(2);
    words->addWidget(title);
    words->addWidget(hint);
    auto *top = new QHBoxLayout;
    top->setSpacing(12);
    top->addWidget(avatar, 0, Qt::AlignTop);
    top->addLayout(words, 1);
    top->addWidget(m_ring, 0, Qt::AlignTop);

    m_code = new QLineEdit;
    m_code->setValidator(new QRegularExpressionValidator(QRegularExpression(QStringLiteral("[A-Za-z0-9]{0,16}")), m_code));
    m_code->setPlaceholderText(tr("Code"));
    m_code->setFrame(false);
    m_code->setAttribute(Qt::WA_MacShowFocusRect, false);
    QFont big = Theme::mono(1.9, QFont::DemiBold);
    big.setLetterSpacing(QFont::AbsoluteSpacing, 4);
    m_code->setFont(big);
    QPalette clear = m_code->palette();
    clear.setColor(QPalette::Base, Qt::transparent);
    m_code->setPalette(clear);
    auto *field = new FieldBox;
    field->setMinimumHeight(60);
    auto *fieldLayout = new QHBoxLayout(field);
    fieldLayout->setContentsMargins(18, 6, 14, 6);
    fieldLayout->addWidget(m_code);

    m_left = new Ui::Text({}, 0.95, QFont::DemiBold, Ui::Text::Ink::Tone);
    m_left->setTone(Theme::Tone::Input);
    auto *tip = new Ui::Text(tr("Spaces and dashes are left out; Paste sends it right away."), 0.88, QFont::Normal,
                             Ui::Text::Ink::Faint);
    tip->setWordWrap(true);

    auto *body = new QVBoxLayout;
    body->setContentsMargins(22, 22, 22, 18);
    body->setSpacing(12);
    body->addLayout(top);
    body->addWidget(field);
    body->addWidget(m_left);
    body->addWidget(tip);

    auto *cancel = new Ui::Button(tr("Cancel Connection"), Ui::Button::Kind::Link);
    cancel->setTone(Theme::Tone::Failed);
    auto *pasteButton = new Ui::Button(tr("Paste"), Ui::Button::Kind::Plain);
    pasteButton->setGlyph(Icons::Name::Paste);
    m_send = new Ui::Button(tr("Send"), Ui::Button::Kind::Primary);
    m_send->setDefault(true);
    m_send->setEnabled(false);
    auto *footer = new Footer;
    auto *buttons = new QHBoxLayout(footer);
    buttons->setContentsMargins(14, 12, 16, 12);
    buttons->setSpacing(8);
    buttons->addWidget(cancel);
    buttons->addStretch(1);
    buttons->addWidget(pasteButton);
    buttons->addWidget(m_send);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    layout->addLayout(body);
    layout->addWidget(footer);

    connect(m_code, &QLineEdit::textChanged, this,
            [this] { m_send->setEnabled(!m_sent && acceptable(m_code->text()) && m_until > QDateTime::currentSecsSinceEpoch()); });
    connect(m_code, &QLineEdit::returnPressed, this, &CodeDialog::send);
    connect(pasteButton, &QPushButton::clicked, this, &CodeDialog::paste);
    connect(m_send, &QPushButton::clicked, this, &CodeDialog::send);
    connect(cancel, &QPushButton::clicked, this, &CodeDialog::reject);
    connect(&m_timer, &QTimer::timeout, this, &CodeDialog::tick);
    m_timer.start(1s);
    tick();
    m_code->setFocus();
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
    m_ring->set(qMax<qint64>(0, left), m_total, tr("%1s", "seconds left").arg(qMax<qint64>(0, left)));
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
        auto *d = new CodeDialog(row.id, Describe::name(row), row.codeUntil, Describe::initials(row, state),
                                 Describe::key(row));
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
