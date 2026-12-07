#include "KeepUpEditor.h"

#include "KeepUp.h"
#include "ui/Theme.h"
#include "ui/Widgets.h"

#include <QAbstractButton>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLocale>
#include <QPainter>
#include <QTimeEdit>

using namespace Qt::StringLiterals;

namespace {

// A day of the week, on or off.
class DayButton : public QAbstractButton
{
public:
    explicit DayButton(const QString &text, QWidget *parent = nullptr)
        : QAbstractButton(parent)
    {
        setText(text);
        setCheckable(true);
        setCursor(Qt::PointingHandCursor);
        setFocusPolicy(Qt::TabFocus);
        setFont(Theme::font(0.9, QFont::DemiBold));
    }

    QSize sizeHint() const override
    {
        const QFontMetrics fm(font());
        return {qMax(40, fm.horizontalAdvance(text()) + 18), fm.height() + 10};
    }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        const Theme::Surfaces &s = Theme::surfaces(Theme::isDark(this));
        if (!isEnabled())
            p.setOpacity(0.45);
        const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
        const qreal radius = r.height() / 2;
        p.setPen(isChecked() ? QPen(Qt::NoPen) : QPen(s.line, 1));
        p.setBrush(isChecked() ? Ui::accent(this) : s.sunken);
        p.drawRoundedRect(r, radius, radius);
        if (hasFocus()) {
            QColor ring = Ui::accent(this);
            ring.setAlphaF(0.5);
            p.setPen(QPen(ring, 2));
            p.setBrush(Qt::NoBrush);
            p.drawRoundedRect(r.adjusted(-0.5, -0.5, 0.5, 0.5), radius, radius);
        }
        p.setPen(isChecked() ? QColor(Qt::white) : s.text2);
        p.setFont(font());
        p.drawText(rect(), Qt::AlignCenter, text());
    }
};

QTime timeOf(const QString &stored, QTime fallback)
{
    const QTime t = QTime::fromString(stored, u"HH:mm"_s);
    return t.isValid() ? t : fallback;
}

QTimeEdit *timeEdit(const QString &name)
{
    auto *edit = new QTimeEdit;
    edit->setDisplayFormat(QLocale().timeFormat(QLocale::ShortFormat));
    edit->setAccessibleName(name);
    edit->setKeyboardTracking(false);
    return edit;
}

Ui::Text *label(const QString &text)
{
    return new Ui::Text(text, 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
}

} // namespace

KeepUpEditor::KeepUpEditor(QWidget *parent)
    : QWidget(parent)
{
    m_on = new Ui::Switch;
    m_on->setAccessibleName(tr("Keep it connected"));
    auto *onWords = new Ui::Text(tr("Connect it again when it drops in these hours"), 0.95);
    onWords->setWordWrap(true);
    auto *onRow = new QHBoxLayout;
    onRow->setSpacing(10);
    onRow->addWidget(m_on, 0, Qt::AlignVCenter);
    onRow->addWidget(onWords, 1);

    m_details = new QWidget;
    m_from = timeEdit(tr("From"));
    m_to = timeEdit(tr("To"));
    m_span = new Ui::Text({}, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
    auto *hoursRow = new QHBoxLayout;
    hoursRow->setSpacing(8);
    hoursRow->addWidget(m_from);
    hoursRow->addWidget(new Ui::Text(tr("to", "from a time to another"), 0.95, QFont::Normal, Ui::Text::Ink::Secondary));
    hoursRow->addWidget(m_to);
    hoursRow->addSpacing(4);
    hoursRow->addWidget(m_span, 1);

    // in the order of the user's week
    auto *daysRow = new QHBoxLayout;
    daysRow->setSpacing(6);
    for (int d = 1; d <= 7; ++d)
        m_days.append(new DayButton(QLocale().dayName(d, QLocale::ShortFormat)));
    const int first = int(QLocale().firstDayOfWeek());
    for (int i = 0; i < 7; ++i) {
        QAbstractButton *b = m_days[(first - 1 + i) % 7];
        b->setAccessibleName(QLocale().dayName((first - 1 + i) % 7 + 1));
        daysRow->addWidget(b);
    }
    daysRow->addStretch(1);

    m_atStart = new Ui::Switch;
    m_atStart->setAccessibleName(tr("Also connect it when they begin"));
    auto *startWords = new QVBoxLayout;
    startWords->setSpacing(1);
    startWords->addWidget(new Ui::Text(tr("Also connect it when they begin"), 0.95));
    auto *startHint = new Ui::Text(tr("And when the app opens within them. Not after you disconnect it: then it is "
                                      "left alone until they end."),
                                   0.88, QFont::Normal, Ui::Text::Ink::Faint);
    startHint->setWordWrap(true);
    startWords->addWidget(startHint);
    auto *startRow = new QHBoxLayout;
    startRow->setSpacing(10);
    startRow->addWidget(m_atStart, 0, Qt::AlignTop);
    startRow->addLayout(startWords, 1);

    auto *grid = new QGridLayout(m_details);
    grid->setContentsMargins(0, 0, 0, 0);
    grid->setHorizontalSpacing(12);
    grid->setVerticalSpacing(10);
    grid->setColumnMinimumWidth(0, 110);
    grid->setColumnStretch(1, 1);
    grid->addWidget(label(tr("Hours")), 0, 0, Qt::AlignRight | Qt::AlignVCenter);
    grid->addLayout(hoursRow, 0, 1);
    grid->addWidget(label(tr("Days")), 1, 0, Qt::AlignRight | Qt::AlignVCenter);
    grid->addLayout(daysRow, 1, 1);
    grid->addLayout(startRow, 2, 1);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(12);
    layout->addLayout(onRow);
    layout->addWidget(m_details);

    connect(m_on, &QAbstractButton::toggled, this, [this] {
        refresh();
        emit changed();
    });
    for (QTimeEdit *e : {m_from, m_to}) {
        connect(e, &QTimeEdit::timeChanged, this, [this] {
            refresh();
            emit changed();
        });
    }
    for (QAbstractButton *b : std::as_const(m_days))
        connect(b, &QAbstractButton::toggled, this, &KeepUpEditor::changed);
    connect(m_atStart, &QAbstractButton::toggled, this, &KeepUpEditor::changed);

    setValue({});
}

void KeepUpEditor::setValue(const QJsonObject &keepUp)
{
    const QSignalBlocker b1(m_from);
    const QSignalBlocker b2(m_to);
    // what a new one starts from: a working day
    m_on->setCheckedQuietly(!keepUp.isEmpty());
    m_from->setTime(timeOf(keepUp["from"_L1].toString(), QTime(8, 0)));
    m_to->setTime(timeOf(keepUp["to"_L1].toString(), QTime(18, 0)));
    QList<int> days;
    for (const QJsonValue v : keepUp["days"_L1].toArray())
        days.append(v.toInt());
    if (keepUp.isEmpty())
        days = {1, 2, 3, 4, 5};
    for (int d = 1; d <= 7; ++d) {
        const QSignalBlocker blocker(m_days[d - 1]);
        m_days[d - 1]->setChecked(days.contains(d));
    }
    m_atStart->setCheckedQuietly(keepUp["connect_at_start"_L1].toBool());
    refresh();
}

QJsonObject KeepUpEditor::value() const
{
    if (!m_on->isChecked())
        return {};
    KeepUpHours h;
    h.from = m_from->time().hour() * 60 + m_from->time().minute();
    h.to = m_to->time().hour() * 60 + m_to->time().minute();
    for (int d = 1; d <= 7; ++d) {
        if (m_days[d - 1]->isChecked())
            h.days.append(d);
    }
    h.connectAtStart = m_atStart->isChecked();
    return h.toJson();
}

void KeepUpEditor::refresh()
{
    m_details->setEnabled(m_on->isChecked());
    const int from = m_from->time().hour() * 60 + m_from->time().minute();
    const int to = m_to->time().hour() * 60 + m_to->time().minute();
    if (from == to)
        m_span->setTextIfChanged(tr("the whole day"));
    else if (to < from)
        m_span->setTextIfChanged(tr("past midnight, into the next day"));
    else
        m_span->setTextIfChanged({});
}
