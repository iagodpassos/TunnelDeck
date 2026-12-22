#include "UpdateCheck.h"

#include "Preferences.h"
#include "ServiceText.h"
#include "tunneldeck.h"

#include <QCoreApplication>
#include <QDesktopServices>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QSettings>
#include <QVersionNumber>

#include <thread>

using namespace Qt::StringLiterals;

namespace {

const QString On = u"update/check"_s;
const QString Checked = u"update/checked"_s;
const QString Latest = u"update/latest"_s;
const QString Skipped = u"update/skipped"_s;

QSettings settings()
{
    return QSettings(Preferences::path(), QSettings::IniFormat);
}

// Only what a release is numbered like: the preferences are a file anyone
// may have edited, and the version goes into a page's address.
QVersionNumber version(const QString &text)
{
    qsizetype end = 0;
    const QVersionNumber v = QVersionNumber::fromString(text, &end);
    return end == text.size() && v.segmentCount() >= 2 && v.segmentCount() <= 4 ? v.normalized() : QVersionNumber();
}

} // namespace

UpdateCheck *UpdateCheck::instance()
{
    static UpdateCheck check;
    return &check;
}

UpdateCheck::UpdateCheck()
    : m_clock([] { return QDateTime::currentDateTimeUtc(); })
    , m_fetcher([](Answer answer) {
        // a thread of its own: the question may wait a quarter of a minute,
        // which quitting does not have to
        std::thread([answer = std::move(answer)] {
            char *raw = td_update_check();
            const QJsonObject out = QJsonDocument::fromJson(QByteArray(raw)).object();
            td_string_free(raw);
            QMetaObject::invokeMethod(qApp, [answer, out] { answer(out); }, Qt::QueuedConnection);
        }).detach();
    })
    , m_opener([](const QUrl &url) { QDesktopServices::openUrl(url); })
{
    // the app stays open for days: it looks now and then whether a day
    // went by
    m_timer.setInterval(15 * 60 * 1000);
    connect(&m_timer, &QTimer::timeout, this, &UpdateCheck::tick);
}

void UpdateCheck::setClock(std::function<QDateTime()> clock)
{
    m_clock = std::move(clock);
}

void UpdateCheck::setCurrent(const QString &version)
{
    m_current = version;
}

void UpdateCheck::setFetcher(std::function<void(Answer)> fetcher)
{
    m_fetcher = std::move(fetcher);
}

void UpdateCheck::setOpener(std::function<void(const QUrl &)> opener)
{
    m_opener = std::move(opener);
}

void UpdateCheck::reload()
{
    ++m_round;
    m_checking = false;
    m_problem.clear();
    m_notBefore = {};
    emit changed();
}

QString UpdateCheck::current() const
{
    return m_current.isEmpty() ? QCoreApplication::applicationVersion() : m_current;
}

void UpdateCheck::start()
{
    // not in the way of the app coming up
    QTimer::singleShot(20 * 1000, this, &UpdateCheck::tick);
    m_timer.start();
}

bool UpdateCheck::enabled() const
{
    // off until the user turns it on: TunnelDeck asks nothing of the network
    // for itself unasked
    return settings().value(On, false).toBool();
}

void UpdateCheck::setEnabled(bool on)
{
    if (on == enabled())
        return;
    settings().setValue(On, on);
    emit changed();
    // turned on: no reason to wait for the next look
    if (on)
        tick();
}

QString UpdateCheck::latest() const
{
    const QString kept = settings().value(Latest).toString();
    return version(kept).isNull() ? QString() : kept;
}

bool UpdateCheck::isNewer() const
{
    const QString kept = latest();
    const QVersionNumber mine = version(current());
    return !kept.isEmpty() && !mine.isNull() && version(kept) > mine;
}

bool UpdateCheck::available() const
{
    return enabled() && isNewer() && version(settings().value(Skipped).toString()) != version(latest());
}

QUrl UpdateCheck::page() const
{
    const QString kept = latest();
    return kept.isEmpty() ? QUrl(u"https://github.com/iagodpassos/TunnelDeck/releases"_s)
                          : QUrl(u"https://github.com/iagodpassos/TunnelDeck/releases/tag/v"_s + kept);
}

QDateTime UpdateCheck::lastChecked() const
{
    return settings().value(Checked).toDateTime();
}

void UpdateCheck::tick()
{
    if (!enabled() || m_checking)
        return;
    const QDateTime now = m_clock();
    if (m_notBefore.isValid() && now < m_notBefore)
        return;
    const QDateTime last = lastChecked();
    // a clock set back does not put the question off for ever
    if (last.isValid() && last <= now && last.secsTo(now) < Every)
        return;
    ask();
}

void UpdateCheck::checkNow()
{
    if (!m_checking)
        ask();
}

void UpdateCheck::ask()
{
    m_checking = true;
    emit changed();
    m_fetcher([this, round = m_round](const QJsonObject &answer) {
        if (round == m_round)
            answered(answer);
    });
}

void UpdateCheck::answered(const QJsonObject &answer)
{
    m_checking = false;
    const QString found = answer[u"latest"_s].toString();
    if (answer[u"ok"_s].toBool() && !version(found).isNull()) {
        m_problem.clear();
        m_notBefore = {};
        QSettings s = settings();
        s.setValue(Checked, m_clock());
        s.setValue(Latest, found);
    } else {
        const QString error = answer[u"error"_s].toString();
        m_problem = error.isEmpty() ? tr("GitHub's answer could not be read.") : ServiceText::translate(error);
        m_notBefore = m_clock().addSecs(Again);
    }
    emit changed();
}

void UpdateCheck::skip()
{
    settings().setValue(Skipped, latest());
    emit changed();
}

void UpdateCheck::openPage()
{
    m_opener(page());
}

// ---- the strip

UpdateStrip::UpdateStrip(bool compact, QWidget *parent)
    : Ui::Card(parent)
{
    setRadius(compact ? 11 : 12);
    m_text = new Ui::Text({}, compact ? 0.9 : 0.97, QFont::Normal, Ui::Text::Ink::Secondary);
    m_text->setWordWrap(true);

    // the release's page: what is new in it, and what to install
    m_button = new Ui::Button(tr("See What Is New"), Ui::Button::Kind::Tinted);
    connect(m_button, &QPushButton::clicked, this, [] { UpdateCheck::instance()->openPage(); });
    m_close = new Ui::IconButton(Icons::Name::Close, tr("Skip This Version"));
    m_close->setAccessibleName(tr("Skip This Version"));
    connect(m_close, &QAbstractButton::clicked, this, [] { UpdateCheck::instance()->skip(); });

    auto *row = new QHBoxLayout(this);
    row->setContentsMargins(compact ? 12 : 16, compact ? 8 : 10, compact ? 6 : 8, compact ? 8 : 10);
    row->setSpacing(compact ? 8 : 12);
    row->addWidget(m_text, 1);
    row->addWidget(m_button, 0, Qt::AlignVCenter);
    row->addWidget(m_close, 0, Qt::AlignVCenter);

    connect(UpdateCheck::instance(), &UpdateCheck::changed, this, &UpdateStrip::follow);
    hide();
    follow();
}

void UpdateStrip::follow()
{
    const UpdateCheck *check = UpdateCheck::instance();
    const bool available = check->available();
    if (available)
        m_text->setTextIfChanged(tr("TunnelDeck %1 is available.").arg(check->latest()));
    if (available == !isHidden())
        return;
    setVisible(available);
    emit shownChanged();
}
