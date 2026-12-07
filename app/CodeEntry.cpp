#include "CodeEntry.h"

#include "ui/Widgets.h"

#include <QClipboard>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QPainter>
#include <QRegularExpressionValidator>
#include <QVBoxLayout>

#include <algorithm>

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
        p.drawRoundedRect(r, 10, 10);
        QColor edge = Ui::accent(this);
        edge.setAlphaF(isEnabled() ? 0.8f : 0.3f);
        p.setPen(QPen(edge, 1.6));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(r, 10, 10);
    }
};

} // namespace

CodeEntry::CodeEntry(QWidget *parent)
    : QWidget(parent)
{
    m_code = new QLineEdit;
    m_code->setValidator(new QRegularExpressionValidator(QRegularExpression(QStringLiteral("[A-Za-z0-9]{0,16}")), m_code));
    m_code->setPlaceholderText(tr("Code"));
    m_code->setAccessibleName(tr("One-time code"));
    m_code->setFrame(false);
    m_code->setAttribute(Qt::WA_MacShowFocusRect, false);
    QFont big = Theme::mono(1.45, QFont::DemiBold);
    big.setLetterSpacing(QFont::AbsoluteSpacing, 3);
    m_code->setFont(big);
    QPalette clear = m_code->palette();
    clear.setColor(QPalette::Base, Qt::transparent);
    m_code->setPalette(clear);
    auto *box = new FieldBox;
    box->setMinimumHeight(46);
    box->setFixedWidth(250);
    auto *boxLayout = new QHBoxLayout(box);
    boxLayout->setContentsMargins(14, 4, 10, 4);
    boxLayout->addWidget(m_code);

    m_paste = new Ui::Button(tr("Paste"), Ui::Button::Kind::Plain);
    m_paste->setGlyph(Icons::Name::Paste);
    m_send = new Ui::Button(tr("Send"), Ui::Button::Kind::Primary);
    m_send->setEnabled(false);
    auto *row = new QHBoxLayout;
    row->setSpacing(8);
    row->addWidget(box);
    row->addWidget(m_paste);
    row->addWidget(m_send);
    row->addStretch(1);

    auto *tip = new Ui::Text(tr("Spaces and dashes are left out; Paste sends it right away."), 0.88, QFont::Normal,
                             Ui::Text::Ink::Faint);
    tip->setWordWrap(true);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 4, 0, 0);
    layout->setSpacing(6);
    layout->addLayout(row);
    layout->addWidget(tip);

    connect(m_code, &QLineEdit::textChanged, this, &CodeEntry::update);
    connect(m_code, &QLineEdit::returnPressed, this, &CodeEntry::send);
    connect(m_paste, &QPushButton::clicked, this, &CodeEntry::paste);
    connect(m_send, &QPushButton::clicked, this, &CodeEntry::send);
}

QString CodeEntry::clean(const QString &text)
{
    QString code = text;
    code.removeIf([](QChar c) { return c.isSpace() || c == u'-'; });
    return code;
}

bool CodeEntry::acceptable(const QString &code)
{
    return code.size() >= 4 && code.size() <= 16
        && std::all_of(code.begin(), code.end(), [](QChar c) { return c.unicode() < 128 && c.isLetterOrNumber(); });
}

void CodeEntry::ask(const QString &profileId, qint64 until, qint64 now)
{
    // the gateway asks again: a new code
    if (profileId != m_id || until != m_until) {
        m_id = profileId;
        m_until = until;
        m_sent = false;
        m_code->clear();
    }
    m_late = until <= now;
    update();
}

void CodeEntry::focusField()
{
    m_code->setFocus(Qt::OtherFocusReason);
}

void CodeEntry::update()
{
    const bool open = !m_sent && !m_late;
    m_code->setEnabled(open);
    m_paste->setEnabled(open);
    m_send->setEnabled(open && acceptable(m_code->text()));
}

void CodeEntry::paste()
{
    const QString code = clean(QGuiApplication::clipboard()->text()).left(16);
    m_code->setText(code);
    m_code->setFocus();
    if (acceptable(code))
        send();
}

void CodeEntry::send()
{
    const QString code = clean(m_code->text());
    if (m_sent || m_late || !acceptable(code))
        return;
    m_sent = true;
    update();
    emit answered(m_id, code);
}
