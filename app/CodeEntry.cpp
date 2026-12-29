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
    m_validator = new QRegularExpressionValidator(m_code);
    m_code->setValidator(m_validator);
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

    // outside the field: what is typed takes the place of a text inside it
    m_label = new Ui::Text({}, 0.95, QFont::DemiBold);
    m_label->setBuddy(m_code);
    m_said = new Ui::Text({}, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
    m_said->setWordWrap(true);
    m_said->setTextFormat(Qt::PlainText);
    m_said->hide();
    m_tip = new Ui::Text({}, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
    m_tip->setWordWrap(true);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 4, 0, 0);
    layout->setSpacing(6);
    layout->addWidget(m_label);
    layout->addLayout(row);
    layout->addWidget(m_said);
    layout->addWidget(m_tip);
    setKind(Kind::Any);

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

bool CodeEntry::acceptable(const QString &code, Kind kind)
{
    if (kind == Kind::Authenticator) {
        return code.size() >= 6 && code.size() <= 8
            && std::all_of(code.begin(), code.end(), [](QChar c) { return c >= u'0' && c <= u'9'; });
    }
    return code.size() >= 4 && code.size() <= 16
        && std::all_of(code.begin(), code.end(), [](QChar c) { return c.unicode() < 128 && c.isLetterOrNumber(); });
}

void CodeEntry::setKind(Kind kind)
{
    m_kind = kind;
    const bool app = kind == Kind::Authenticator;
    const QString allowed = app ? QStringLiteral("[0-9]{0,8}") : QStringLiteral("[A-Za-z0-9]{0,16}");
    m_validator->setRegularExpression(QRegularExpression(allowed));
    m_label->setTextIfChanged(app ? tr("Code from your authenticator app") : tr("One-time code"));
    m_code->setAccessibleName(m_label->text());
    m_code->setPlaceholderText(app ? tr("6 digits") : tr("Code"));
    m_tip->setTextIfChanged(app ? tr("Open the authenticator app on your phone and type the code it shows for this "
                                     "VPN. Paste sends it right away.")
                                : tr("Spaces and dashes are left out; Paste sends it right away."));
}

void CodeEntry::ask(const QString &profileId, qint64 until, qint64 now, Kind kind, const QString &said)
{
    // the gateway asks again: a new code
    if (profileId != m_id || until != m_until) {
        // and it asks again because it did not take the one sent
        m_turnedDown = profileId == m_id && m_sent;
        m_id = profileId;
        m_until = until;
        m_sent = false;
        m_code->clear();
    }
    if (kind != m_kind)
        setKind(kind);
    // in place, where the code is typed again
    QString words = said;
    if (m_turnedDown)
        words = said.isEmpty() ? tr("That code was not accepted. Type the one the app shows now.")
                               : tr("That code was not accepted: %1").arg(said);
    m_said->setTextIfChanged(words);
    if (m_turnedDown)
        m_said->setTone(Theme::Tone::Failed);
    else
        m_said->setInk(Ui::Text::Ink::Secondary);
    m_said->setVisible(!words.isEmpty());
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
    m_send->setEnabled(open && acceptable(m_code->text(), m_kind));
}

void CodeEntry::paste()
{
    const QString code = clean(QGuiApplication::clipboard()->text()).left(m_kind == Kind::Authenticator ? 8 : 16);
    // what cannot be a code of this kind stays out of the field
    int at = 0;
    QString checked = code;
    if (m_validator->validate(checked, at) == QValidator::Invalid)
        return;
    m_code->setText(code);
    m_code->setFocus();
    if (acceptable(code, m_kind))
        send();
}

void CodeEntry::send()
{
    const QString code = clean(m_code->text());
    if (m_sent || m_late || !acceptable(code, m_kind))
        return;
    m_sent = true;
    update();
    emit answered(m_id, code);
}
