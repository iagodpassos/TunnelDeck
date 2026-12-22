#include "StarPrompt.h"

#include "Describe.h"
#include "HealthPage.h"
#include "Preferences.h"
#include "UpdateCheck.h"

#include <QDesktopServices>
#include <QHBoxLayout>
#include <QPainter>
#include <QSettings>

#include <algorithm>

using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

const QString Days = u"star/days"_s;
const QString LastDay = u"star/lastDay"_s;
const QString Came = u"star/connections"_s;
const QString Seen = u"star/seen"_s;
const QString LastSeen = u"star/lastSeen"_s;
const QString Done = u"star/done"_s;

QSettings settings()
{
    return QSettings(Preferences::path(), QSettings::IniFormat);
}

// Nothing that asks for the user's eyes: the request waits its turn.
bool quiet(const AppState &state)
{
    if (state.service.kind != ServiceState::Kind::Running)
        return false;
    const LicenseInfo &l = state.license;
    if (l.state == LicenseInfo::State::Grace || l.state == LicenseInfo::State::Required
        || (l.state == LicenseInfo::State::Trial && l.daysLeft <= 14))
        return false;
    for (const ConnectionRow &r : state.profiles) {
        const Tone tone = Describe::tone(r);
        if (tone != Tone::Idle && tone != Tone::Up)
            return false;
    }
    // nor while Diagnostics has something to look at
    const auto items = HealthPage::itemsOf(state);
    return std::none_of(items.begin(), items.end(),
                        [](const auto &i) { return i.first == Tone::Failed || i.first == Tone::Warning; });
}

// The star, in gold in either theme.
class Star : public QWidget
{
public:
    explicit Star(int size)
        : m_size(size)
    {
        setFixedSize(size, size);
    }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        const QColor gold = Theme::isDark(this) ? QColor(0xf5, 0xb9, 0x2e) : QColor(0xd9, 0x8a, 0x00);
        p.drawPixmap(QPointF(0, 0), Icons::pixmap(Icons::Name::Star, gold, m_size, devicePixelRatioF()));
    }

private:
    int m_size;
};

} // namespace

StarPrompt *StarPrompt::instance()
{
    static StarPrompt prompt;
    return &prompt;
}

StarPrompt::StarPrompt()
    : m_clock([] { return QDate::currentDate(); })
    , m_opener([](const QUrl &url) { QDesktopServices::openUrl(url); })
{
    connect(UpdateCheck::instance(), &UpdateCheck::changed, this, [this] {
        if (std::exchange(m_was, due()) != m_was)
            emit changed();
    });
}

QUrl StarPrompt::page()
{
    return QUrl(u"https://github.com/iagodpassos/TunnelDeck"_s);
}

void StarPrompt::setClock(std::function<QDate()> clock)
{
    m_clock = std::move(clock);
}

void StarPrompt::setOpener(std::function<void(const QUrl &)> opener)
{
    m_opener = std::move(opener);
}

void StarPrompt::reload()
{
    m_up.reset();
    m_quiet = false;
    m_was = false;
    emit changed();
}

void StarPrompt::countDay()
{
    QSettings s = settings();
    // nothing is counted past what the request waits for, nor once it was
    // answered
    const int days = s.value(Days).toInt();
    if (s.value(Done).toBool() || days >= DaysOfUse)
        return;
    const QString day = m_clock().toString(Qt::ISODate);
    if (s.value(LastDay).toString() == day)
        return;
    s.setValue(LastDay, day);
    s.setValue(Days, days + 1);
}

void StarPrompt::setState(const AppState &state)
{
    // the app stays open for days: each one it is used on counts
    countDay();

    QSet<QString> up;
    for (const ConnectionRow &r : state.profiles) {
        if (r.managed && r.connected())
            up.insert(r.id);
    }
    // what was up when the app started is not this user's doing just now
    if (m_up) {
        const qsizetype came = (up - *m_up).size();
        QSettings s = settings();
        const int had = s.value(Came).toInt();
        if (came > 0 && !s.value(Done).toBool() && had < Connections)
            s.setValue(Came, int(qMin<qsizetype>(Connections, had + came)));
    }
    m_up = up;
    m_quiet = quiet(state);
    if (std::exchange(m_was, due()) != m_was)
        emit changed();
}

void StarPrompt::setFailed()
{
    m_quiet = false;
    if (std::exchange(m_was, false))
        emit changed();
}

bool StarPrompt::due() const
{
    // one strip at a time: a newer version has more to say
    if (!m_quiet || UpdateCheck::instance()->available())
        return false;
    const QSettings s = settings();
    if (s.value(Done).toBool())
        return false;
    if (s.value(Days).toInt() < DaysOfUse || s.value(Came).toInt() < Connections)
        return false;
    // a day that has seen the strip keeps it; another one begins only
    // while there are days left
    return s.value(LastSeen).toString() == m_clock().toString(Qt::ISODate) || s.value(Seen).toInt() < DaysSeen;
}

void StarPrompt::noteSeen()
{
    QSettings s = settings();
    const QString day = m_clock().toString(Qt::ISODate);
    if (s.value(LastSeen).toString() == day)
        return;
    s.setValue(LastSeen, day);
    s.setValue(Seen, s.value(Seen).toInt() + 1);
}

void StarPrompt::finish()
{
    settings().setValue(Done, true);
    m_was = false;
    emit changed();
}

void StarPrompt::openPage()
{
    m_opener(page());
    finish();
}

// ---- the strip

StarStrip::StarStrip(bool compact, QWidget *parent)
    : Ui::Card(parent)
{
    setRadius(compact ? 11 : 12);
    auto *text = new Ui::Text(tr("Enjoying TunnelDeck? A star on GitHub helps other people find it."), compact ? 0.9 : 0.97,
                              QFont::Normal, Ui::Text::Ink::Secondary);
    text->setWordWrap(true);

    // the project's page, where the star is given: the answer "yes"
    m_button = new Ui::Button(tr("Star on GitHub"), Ui::Button::Kind::Tinted);
    connect(m_button, &QPushButton::clicked, this, [this] {
        emit answered();
        StarPrompt::instance()->openPage();
    });
    // and the answer "no"
    m_close = new Ui::IconButton(Icons::Name::Close, tr("Do Not Ask Again"));
    m_close->setAccessibleName(tr("Do Not Ask Again"));
    connect(m_close, &QAbstractButton::clicked, this, [this] {
        emit answered();
        StarPrompt::instance()->finish();
    });

    auto *row = new QHBoxLayout(this);
    row->setContentsMargins(compact ? 12 : 16, compact ? 8 : 10, compact ? 6 : 8, compact ? 8 : 10);
    row->setSpacing(compact ? 8 : 12);
    row->addWidget(new Star(compact ? 15 : 17), 0, Qt::AlignVCenter);
    row->addWidget(text, 1);
    row->addWidget(m_button, 0, Qt::AlignVCenter);
    row->addWidget(m_close, 0, Qt::AlignVCenter);

    // either answer, given on any strip, takes every strip away
    connect(StarPrompt::instance(), &StarPrompt::changed, this, &StarStrip::follow);
    setVisible(StarPrompt::instance()->due());
}

void StarStrip::follow()
{
    const bool due = StarPrompt::instance()->due();
    if (due == !isHidden())
        return;
    setVisible(due);
    emit shownChanged();
}

void StarStrip::showEvent(QShowEvent *event)
{
    Ui::Card::showEvent(event);
    StarPrompt::instance()->noteSeen();
}
