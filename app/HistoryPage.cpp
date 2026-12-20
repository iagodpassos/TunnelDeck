#include "HistoryPage.h"

#include "Describe.h"
#include "ServiceText.h"
#include "SettingsStore.h"
#include "StarPrompt.h"
#include "ui/Widgets.h"

#include <QHBoxLayout>
#include <QJsonArray>
#include <QLocale>
#include <QScrollArea>
#include <QVBoxLayout>

#include <algorithm>

using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

// how many rows at first, and with each Show More
constexpr int Page = 200;

QString clock(qint64 at)
{
    return QLocale().toString(QDateTime::fromSecsSinceEpoch(at).time(), QLocale::ShortFormat);
}

// to the second: what an audit asks for
QString moment(qint64 at)
{
    const QDateTime when = QDateTime::fromSecsSinceEpoch(at);
    return QLocale().toString(when.date(), QLocale::ShortFormat) + u' ' + when.time().toString(u"HH:mm:ss"_s);
}

qint64 startOf(const HistoryPage::Record &r)
{
    return r.connected ? r.connected : r.began;
}

// One connection of the history: a line at a glance, and the rest under
// it once clicked.
class Row : public Ui::Card
{
public:
    Row(const QString &initials, const QString &key, const QString &name, const QString &when, const QString &lasted,
        Tone tone, const QString &end, const QStringList &details)
    {
        setRadius(10);
        setClickable(true);
        auto *avatar = new Ui::Avatar(30);
        avatar->set(initials, key);
        auto *words = new QVBoxLayout;
        words->setSpacing(1);
        words->addWidget(new Ui::Text(name, 1.0, QFont::DemiBold));
        words->addWidget(new Ui::Text(when, 0.92, QFont::Normal, Ui::Text::Ink::Secondary));
        auto *pill = new Ui::Pill;
        pill->set(tone, end);
        auto *top = new QHBoxLayout;
        top->setSpacing(12);
        top->addWidget(avatar, 0, Qt::AlignVCenter);
        top->addLayout(words, 1);
        if (!lasted.isEmpty())
            top->addWidget(new Ui::Text(lasted, 1.0, QFont::DemiBold), 0, Qt::AlignVCenter);
        top->addWidget(pill, 0, Qt::AlignVCenter);

        m_details = new QWidget;
        auto *lines = new QVBoxLayout(m_details);
        lines->setContentsMargins(42, 4, 0, 2);
        lines->setSpacing(3);
        for (const QString &line : details) {
            auto *text = new Ui::Text(line, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
            text->setWordWrap(true);
            text->setTextInteractionFlags(Qt::TextSelectableByMouse);
            lines->addWidget(text);
        }
        m_details->hide();

        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(12, 9, 12, 9);
        layout->setSpacing(4);
        layout->addLayout(top);
        layout->addWidget(m_details);
        setAccessibleName(u"%1, %2, %3"_s.arg(name, when, end));
        connect(this, &Ui::Card::clicked, this, [this] { m_details->setVisible(m_details->isHidden()); });
    }

private:
    QWidget *m_details;
};

} // namespace

qint64 HistoryPage::Record::upWithin(qint64 from, qint64 to, qint64 now) const
{
    if (!connected)
        return 0;
    const qint64 until = qMax(connected, ended ? ended : now);
    const auto within = [from, to](qint64 a, qint64 b) { return qMax<qint64>(0, qMin(b, to) - qMax(a, from)); };
    qint64 up = within(connected, until);
    for (const Drop &d : drops)
        up -= within(qMin(d.at, until), qMin(d.back ? d.back : until, until));
    return qMax<qint64>(0, up);
}

HistoryPage::HistoryPage(SettingsStore *store, QWidget *parent)
    : QWidget(parent)
    , m_store(store)
    , m_clock([] { return QDateTime::currentDateTime(); })
    , m_limit(Page)
{
    auto *title = new Ui::Text(tr("History"), 1.65, QFont::Bold);
    auto *intro = new Ui::Text(tr("Every connection as TunnelDeck's service wrote it down: when it came up, for how "
                                  "long, and how it ended. It stays on this computer."),
                               1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    intro->setWordWrap(true);

    // ---- while it is off
    m_off = new Ui::Card;
    m_off->setToneFill(Tone::Warning);
    auto *offWords = new Ui::Text(tr("The history is off: connections are not being written down."));
    offWords->setWordWrap(true);
    auto *offButton = new Ui::Button(tr("Settings"));
    connect(offButton, &QPushButton::clicked, this, &HistoryPage::settingsRequested);
    auto *offLayout = new QHBoxLayout(m_off);
    offLayout->setContentsMargins(16, 10, 10, 10);
    offLayout->setSpacing(12);
    offLayout->addWidget(offWords, 1);
    offLayout->addWidget(offButton);
    m_off->hide();

    // ---- which part of it
    m_period = new Ui::Segmented({tr("Month"), tr("Last 90 Days"), tr("Everything")});
    m_period->setAccessibleDescription(tr("The period shown"));
    connect(m_period, &Ui::Segmented::currentChanged, this, [this] {
        m_limit = Page;
        reload();
    });
    m_earlier = new Ui::Button(u"‹"_s);
    m_earlier->setAccessibleName(tr("The month before"));
    m_earlier->setToolTip(tr("The month before"));
    m_later = new Ui::Button(u"›"_s);
    m_later->setAccessibleName(tr("The month after"));
    m_later->setToolTip(tr("The month after"));
    connect(m_earlier, &QPushButton::clicked, this, [this] { step(-1); });
    connect(m_later, &QPushButton::clicked, this, [this] { step(1); });
    m_monthName = new Ui::Text({}, 1.0, QFont::DemiBold);
    m_monthName->setMinimumWidth(130);
    m_monthName->setAlignment(Qt::AlignCenter);
    m_monthRow = new QWidget;
    auto *monthLayout = new QHBoxLayout(m_monthRow);
    monthLayout->setContentsMargins(0, 0, 0, 0);
    monthLayout->setSpacing(6);
    monthLayout->addWidget(m_earlier);
    monthLayout->addWidget(m_monthName);
    monthLayout->addWidget(m_later);
    auto *periodRow = new QHBoxLayout;
    periodRow->setSpacing(14);
    periodRow->addWidget(m_period);
    periodRow->addWidget(m_monthRow);
    periodRow->addStretch(1);

    m_attempts = new Ui::Switch;
    m_attempts->setCheckedQuietly(true);
    m_attempts->setAccessibleName(tr("Show the attempts that did not connect"));
    connect(m_attempts, &QAbstractButton::toggled, this, [this] {
        m_limit = Page;
        render();
    });
    auto *attemptsRow = new QHBoxLayout;
    attemptsRow->setSpacing(10);
    attemptsRow->addWidget(new Ui::Text(tr("Show the attempts that did not connect"), 0.95), 0);
    attemptsRow->addWidget(m_attempts, 0, Qt::AlignVCenter);
    attemptsRow->addStretch(1);

    // ---- how much, and whose
    m_summary = new Ui::Card;
    m_total = new Ui::Text({}, 1.45, QFont::Bold);
    m_total->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_totalMore = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Secondary);
    m_totalMore->setWordWrap(true);
    auto *shares = new QWidget;
    m_shares = new QVBoxLayout(shares);
    m_shares->setContentsMargins(0, 6, 0, 0);
    m_shares->setSpacing(2);
    auto *summaryLayout = new QVBoxLayout(m_summary);
    summaryLayout->setContentsMargins(16, 14, 16, 12);
    summaryLayout->setSpacing(2);
    summaryLayout->addWidget(m_total);
    summaryLayout->addWidget(m_totalMore);
    summaryLayout->addWidget(shares);

    // the one request, under what the app has just shown it is good for
    m_star = new StarStrip(false);

    m_note = new Ui::Text({}, 0.92, QFont::Normal, Ui::Text::Ink::Faint);
    m_note->setWordWrap(true);
    m_note->hide();

    // ---- each of them
    auto *rows = new QWidget;
    m_rows = new QVBoxLayout(rows);
    m_rows->setContentsMargins(0, 0, 0, 0);
    m_rows->setSpacing(6);
    m_empty = new Ui::Text(tr("Reading the history…"), 1.05, QFont::Normal, Ui::Text::Ink::Secondary);
    m_empty->setWordWrap(true);
    m_empty->setAlignment(Qt::AlignCenter);
    m_more = new Ui::Button(tr("Show More"));
    m_more->hide();
    connect(m_more, &QPushButton::clicked, this, [this] {
        m_limit += Page;
        render();
    });

    auto *inside = new QWidget;
    auto *layout = new QVBoxLayout(inside);
    layout->setContentsMargins(0, 0, 10, 12);
    layout->setSpacing(12);
    layout->addWidget(title);
    layout->addWidget(intro);
    layout->addSpacing(2);
    layout->addWidget(m_off);
    layout->addLayout(periodRow);
    layout->addWidget(m_summary);
    layout->addWidget(m_star);
    layout->addLayout(attemptsRow);
    layout->addWidget(m_note);
    layout->addWidget(rows);
    layout->addSpacing(18);
    layout->addWidget(m_empty);
    layout->addWidget(m_more, 0, Qt::AlignHCenter);
    layout->addStretch(1);

    auto *area = new QScrollArea;
    area->setWidget(inside);
    area->setWidgetResizable(true);
    area->setFrameShape(QFrame::NoFrame);
    area->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    area->viewport()->setAutoFillBackground(false);
    inside->setAutoFillBackground(false);
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->addWidget(area);

    connect(m_store, &SettingsStore::historyRead, this, [this](int token, const QJsonObject &result) {
        if (token == m_token)
            fill(result);
    });
    connect(m_store, &SettingsStore::historyChanged, this, [this] {
        if (isVisible())
            reload();
    });
    render();
}

QDateTime HistoryPage::now() const
{
    return m_clock();
}

void HistoryPage::setClock(std::function<QDateTime()> clock)
{
    m_clock = std::move(clock);
    m_month = {};
    render();
}

void HistoryPage::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload();
}

void HistoryPage::setState(const AppState &state)
{
    QStringList names;
    QString seen;
    for (const ConnectionRow &r : state.profiles) {
        names.append(r.name);
        seen += r.id + u'=' + r.session + u';';
    }
    m_names = names;
    // one came, went or dropped: the history has a line more
    if (seen != m_seen && isVisible())
        reload();
    m_seen = seen;
}

std::pair<qint64, qint64> HistoryPage::range() const
{
    const QDateTime at = now();
    switch (Period(m_period->current())) {
    case Month: {
        const QDate first = m_month.isValid() ? m_month : QDate(at.date().year(), at.date().month(), 1);
        return {first.startOfDay().toSecsSinceEpoch(), first.addMonths(1).startOfDay().toSecsSinceEpoch() - 1};
    }
    case Days90:
        return {at.addDays(-90).toSecsSinceEpoch(), at.toSecsSinceEpoch()};
    case Everything:
        break;
    }
    return {0, at.toSecsSinceEpoch()};
}

QString HistoryPage::periodText() const
{
    switch (Period(m_period->current())) {
    case Month: {
        const QDate first = m_month.isValid() ? m_month : QDate(now().date().year(), now().date().month(), 1);
        // as Describe::day(): the month in the language of the words around it
        const QLocale words(Describe::tr("en_US", "the locale of this translation, for the names of the months"));
        return words.toString(first, tr("MMMM yyyy", "a month's pattern for QLocale, as in December 2026"));
    }
    case Days90:
        return tr("the last 90 days");
    case Everything:
        break;
    }
    return tr("all that is kept");
}

void HistoryPage::step(int months)
{
    const QDate today = now().date();
    const QDate current(today.year(), today.month(), 1);
    const QDate next = (m_month.isValid() ? m_month : current).addMonths(months);
    if (next > current)
        return;
    m_month = next;
    m_limit = Page;
    reload();
}

void HistoryPage::only(const QString &profile)
{
    m_only = profile;
    m_limit = Page;
    render();
}

void HistoryPage::reload()
{
    const auto [from, to] = range();
    m_store->readHistory(++m_token, from, to);
    // the month's name and its arrows, at once
    const QDate today = now().date();
    m_monthRow->setVisible(m_period->current() == Month);
    m_monthName->setTextIfChanged(periodText());
    m_later->setEnabled(m_month.isValid() && m_month < QDate(today.year(), today.month(), 1));
}

void HistoryPage::fill(const QJsonObject &result)
{
    m_read = true;
    m_records.clear();
    m_marks.clear();
    m_error.clear();
    if (!result[u"ok"_s].toBool()) {
        m_error = ServiceText::translate(result[u"error"_s].toString());
        m_truncated = false;
        render();
        return;
    }
    m_enabled = result[u"enabled"_s].toBool();
    m_truncated = result[u"truncated"_s].toBool();
    const auto secs = [](const QJsonValue &v) { return qint64(v.toDouble()); };
    for (const QJsonValue &value : result[u"records"_s].toArray()) {
        const QJsonObject o = value.toObject();
        Record r;
        r.session = o[u"session"_s].toString();
        r.profile = o[u"profile"_s].toString();
        r.name = o[u"name"_s].toString();
        r.began = secs(o[u"began"_s]);
        r.connected = secs(o[u"connected"_s]);
        r.ended = secs(o[u"ended"_s]);
        r.end = o[u"end"_s].toString();
        r.detail = o[u"detail"_s].toString();
        r.gateway = o[u"gateway"_s].toString();
        r.address = o[u"address"_s].toString();
        r.iface = o[u"iface"_s].toString();
        r.routes = o[u"routes"_s].toInt();
        r.connectedSecs = secs(o[u"connected_secs"_s]);
        for (const QJsonValue &d : o[u"drops"_s].toArray()) {
            const QJsonObject drop = d.toObject();
            r.drops.append({secs(drop[u"at"_s]), secs(drop[u"back"_s]), drop[u"reason"_s].toString()});
        }
        m_records.append(r);
    }
    for (const QJsonValue &value : result[u"marks"_s].toArray()) {
        const QJsonObject o = value.toObject();
        m_marks.append({secs(o[u"at"_s]), o[u"mark"_s].toString(), o[u"enabled"_s].toBool()});
    }
    render();
}

QString HistoryPage::initialsOf(const QString &name) const
{
    const QString letters = Theme::initials(name, m_names.contains(name) ? m_names : QStringList());
    return letters.isEmpty() ? u"?"_s : letters;
}

void HistoryPage::render()
{
    const qint64 at = now().toSecsSinceEpoch();
    const auto [from, to] = range();
    m_monthRow->setVisible(m_period->current() == Month);
    m_monthName->setTextIfChanged(periodText());
    m_off->setVisible(m_read && m_error.isEmpty() && !m_enabled);
    m_note->setVisible(m_truncated);
    m_note->setTextIfChanged(tr("There is more than fits here: the oldest connections of this period are left out. "
                                "A shorter period shows them."));

    // ---- each connection's share, and all of them
    struct Share
    {
        QString name;
        qint64 up = 0;
        int connections = 0;
    };
    QStringList order;
    QHash<QString, Share> byProfile;
    qint64 up = 0;
    int connections = 0;
    int attempts = 0;
    for (const Record &r : std::as_const(m_records)) {
        Share &share = byProfile[r.profile];
        if (share.name.isEmpty())
            order.append(r.profile);
        // the name it has now
        share.name = r.name;
        const qint64 within = r.upWithin(from, to, at);
        share.up += within;
        share.connections += r.connected ? 1 : 0;
        if (!m_only.isEmpty() && r.profile != m_only)
            continue;
        up += within;
        connections += r.connected ? 1 : 0;
        attempts += r.connected ? 0 : 1;
    }
    if (!m_only.isEmpty() && !byProfile.contains(m_only))
        m_only.clear();
    std::sort(order.begin(), order.end(),
              [&byProfile](const QString &a, const QString &b) { return byProfile[a].up > byProfile[b].up; });
    m_total->setTextIfChanged(tr("%1 connected").arg(Describe::duration(up)));
    QString more = tr("%n connection(s)", nullptr, connections);
    if (attempts)
        more += u", "_s + tr("%n attempt(s) that did not connect", nullptr, attempts);
    more += u" · "_s + periodText();
    if (!m_only.isEmpty())
        more += u" · "_s + tr("only %1").arg(byProfile[m_only].name);
    m_totalMore->setTextIfChanged(more);
    m_summary->setVisible(m_read && m_error.isEmpty() && !m_records.isEmpty());

    Ui::clear(m_shares);
    m_shareTexts.clear();
    for (const QString &profile : std::as_const(order)) {
        if (order.size() < 2)
            break;
        const Share &share = byProfile[profile];
        const QString amount = u"%1 · %2"_s.arg(Describe::duration(share.up),
                                                tr("%n connection(s)", nullptr, share.connections));
        m_shareTexts.append(share.name + u": "_s + amount);
        auto *line = new Ui::Card;
        line->setRadius(8);
        line->setFlat(profile != m_only);
        line->setClickable(true);
        if (profile == m_only)
            line->setWash(profile, 0.22);
        line->setToolTip(profile == m_only ? tr("Show every connection again") : tr("Show only this connection"));
        line->setAccessibleName(share.name + u", "_s + amount);
        auto *avatar = new Ui::Avatar(20);
        avatar->set(initialsOf(share.name), profile);
        auto *lineLayout = new QHBoxLayout(line);
        lineLayout->setContentsMargins(6, 4, 8, 4);
        lineLayout->setSpacing(8);
        lineLayout->addWidget(avatar);
        lineLayout->addWidget(new Ui::Text(share.name, 0.97), 1);
        lineLayout->addWidget(new Ui::Text(amount, 0.95, QFont::Normal, Ui::Text::Ink::Secondary));
        connect(line, &Ui::Card::clicked, this, [this, profile] {
            // queued: the line that was clicked goes with the others
            QMetaObject::invokeMethod(
                this, [this, profile] { only(m_only == profile ? QString() : profile); }, Qt::QueuedConnection);
        });
        m_shares->addWidget(line);
    }

    // ---- the rows, newest first, with what happened to the history itself
    struct Item
    {
        qint64 at;
        const Record *record;
        const Mark *mark;
    };
    QList<Item> items;
    for (const Record &r : std::as_const(m_records)) {
        const bool shown = (m_only.isEmpty() || r.profile == m_only) && (r.connected || m_attempts->isChecked());
        if (shown)
            items.append({startOf(r), &r, nullptr});
    }
    for (const Mark &m : std::as_const(m_marks))
        items.append({m.at, nullptr, &m});
    std::stable_sort(items.begin(), items.end(), [](const Item &a, const Item &b) { return a.at > b.at; });

    Ui::clear(m_rows);
    m_rowTexts.clear();
    m_rowDetails.clear();
    const QDate today = now().date();
    QDate day;
    int shown = 0;
    for (const Item &item : std::as_const(items)) {
        if (shown == m_limit)
            break;
        ++shown;
        const QDate date = QDateTime::fromSecsSinceEpoch(item.at).date();
        if (date != day) {
            day = date;
            const QString words =
                date == today ? tr("Today") : date == today.addDays(-1) ? tr("Yesterday") : Describe::day(date);
            auto *head = new Ui::Text(words, 0.9, QFont::DemiBold, Ui::Text::Ink::Secondary);
            head->setContentsMargins(4, shown == 1 ? 0 : 10, 0, 2);
            m_rows->addWidget(head);
        }
        if (item.mark) {
            const QString what = item.mark->kind == u"cleared" ? tr("The history was erased")
                                 : item.mark->enabled          ? tr("The history was switched on")
                                                               : tr("The history was switched off");
            const QString text = u"%1 · %2"_s.arg(clock(item.at), what);
            auto *line = new Ui::Text(text, 0.92, QFont::Normal, Ui::Text::Ink::Faint);
            line->setContentsMargins(8, 2, 0, 2);
            m_rows->addWidget(line);
            m_rowTexts.append(text);
            m_rowDetails.append(QStringList());
            continue;
        }
        const Record &r = *item.record;
        Tone tone = Tone::Idle;
        QString end;
        if (!r.ended) {
            tone = r.connected ? Tone::Up : Tone::Busy;
            end = r.connected ? tr("Connected") : tr("Connecting");
        } else if (r.end == u"user") {
            end = r.connected ? tr("Disconnected") : tr("Cancelled");
        } else if (r.end == u"dropped") {
            tone = Tone::Failed;
            end = tr("Dropped");
        } else if (r.end == u"expired") {
            tone = Tone::Warning;
            end = tr("Session expired");
        } else if (r.end == u"refused") {
            tone = Tone::Failed;
            end = tr("Refused");
        } else if (r.end == u"stopped") {
            tone = Tone::Warning;
            end = tr("Service or computer stopped");
        } else {
            tone = Tone::Failed;
            end = tr("Did not connect");
        }
        QString when = clock(startOf(r));
        if (r.connected) {
            const QDateTime until = QDateTime::fromSecsSinceEpoch(r.ended);
            const QString last = !r.ended                ? tr("now")
                                 : until.date() == date ? clock(r.ended)
                                                        : QLocale().toString(until, QLocale::ShortFormat);
            when = tr("%1 to %2", "a span of time, as in 08:00 to 11:00").arg(when, last);
        }
        const QString lasted = r.connected ? Describe::duration(r.ended ? r.connectedSecs : r.upWithin(0, at, at))
                                           : QString();

        QStringList details;
        if (r.connected) {
            details.append(tr("Asked for at %1, up at %2").arg(moment(r.began), moment(r.connected)));
            if (r.ended)
                details.append(tr("Ended at %1").arg(moment(r.ended)));
        } else {
            details.append(r.ended ? tr("Asked for at %1, over at %2").arg(moment(r.began), moment(r.ended))
                                   : tr("Asked for at %1").arg(moment(r.began)));
        }
        if (!r.gateway.isEmpty())
            details.append(tr("Gateway: %1").arg(r.gateway));
        if (!r.address.isEmpty())
            details.append(tr("Address in the tunnel: %1").arg(r.address));
        if (!r.iface.isEmpty())
            details.append(tr("Interface: %1").arg(r.iface) + u", "_s + tr("%n route(s)", nullptr, r.routes));
        if (!r.detail.isEmpty())
            details.append(ServiceText::translate(r.detail));
        for (const Drop &d : r.drops) {
            const QString why = ServiceText::translate(d.reason);
            details.append(d.back ? tr("Dropped at %1, back after %2: %3")
                                        .arg(moment(d.at), Describe::duration(d.back - d.at), why)
                                  : tr("Dropped at %1 and did not come back: %2").arg(moment(d.at), why));
        }
        m_rows->addWidget(new Row(initialsOf(r.name), r.profile, r.name, when, lasted, tone, end, details));
        m_rowTexts.append(QStringList{r.name, when, lasted, end}.join(u" · "_s));
        m_rowDetails.append(details);
    }
    m_more->setVisible(items.size() > shown);

    QString empty;
    if (!m_read)
        empty = tr("Reading the history…");
    else if (!m_error.isEmpty())
        empty = tr("The history could not be read: %1").arg(m_error);
    else if (items.isEmpty())
        empty = m_records.isEmpty() ? tr("No connections in this period.") : tr("Nothing to show with these choices.");
    m_empty->setTextIfChanged(empty);
    m_empty->setVisible(!empty.isEmpty());
}

QString HistoryPage::totalText() const
{
    return m_summary->isHidden() ? QString() : m_total->text() + u" · "_s + m_totalMore->text();
}

QStringList HistoryPage::shares() const
{
    return m_shareTexts;
}

QStringList HistoryPage::rows() const
{
    return m_rowTexts;
}

QStringList HistoryPage::details(int row) const
{
    return m_rowDetails.value(row);
}

QString HistoryPage::emptyText() const
{
    return m_empty->isHidden() ? QString() : m_empty->text();
}

QWidget *HistoryPage::offBanner() const
{
    return m_off;
}
