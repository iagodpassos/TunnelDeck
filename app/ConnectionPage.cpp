#include "ConnectionPage.h"

#include "CodeEntry.h"

#include "Describe.h"
#include "LogView.h"
#include "ui/Widgets.h"

#include <QClipboard>
#include <QDateTime>
#include <QGridLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLocale>
#include <QMenu>
#include <QPainter>
#include <QProcess>
#include <QScrollArea>
#include <QStackedWidget>
#include <QVBoxLayout>

using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

// A tile's icon, white on a pair of colors.
class Badge : public QWidget
{
public:
    Badge(Icons::Name icon, QColor from, QColor to)
        : m_icon(icon)
        , m_from(from)
        , m_to(to)
    {
        setFixedSize(22, 22);
    }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        QLinearGradient g(0, 0, width(), height());
        g.setColorAt(0, m_from);
        g.setColorAt(1, m_to);
        p.setPen(Qt::NoPen);
        p.setBrush(g);
        p.drawRoundedRect(QRectF(rect()), 6, 6);
        p.drawPixmap(QPointF(4, 4), Icons::pixmap(m_icon, Qt::white, 14, devicePixelRatioF()));
    }

private:
    Icons::Name m_icon;
    QColor m_from;
    QColor m_to;
};

QScrollArea *scrolling(QWidget *inside)
{
    auto *area = new QScrollArea;
    area->setWidget(inside);
    area->setWidgetResizable(true);
    area->setFrameShape(QFrame::NoFrame);
    area->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    area->viewport()->setAutoFillBackground(false);
    inside->setAutoFillBackground(false);
    return area;
}

Ui::Text *heading(const QString &text)
{
    return new Ui::Text(text, 1.0, QFont::DemiBold);
}

// Chips for `items`, in place of what `layout` held.
void fillChips(Ui::FlowLayout *layout, const QStringList &items)
{
    Ui::clear(layout);
    for (const QString &item : items) {
        auto *chip = new Ui::Chip;
        chip->set(std::nullopt, item, true);
        layout->addWidget(chip);
    }
}

// How many routes the overview shows before "all of them".
constexpr int RoutesAtAGlance = 16;

// "18:39", in the user's format
QString clock(qint64 seconds)
{
    return QLocale().toString(QDateTime::fromSecsSinceEpoch(seconds).time(), QLocale::ShortFormat);
}

} // namespace

// One of the numbers under the connection's name.
class Tile : public Ui::Card
{
public:
    Tile(Icons::Name icon, QColor from, QColor to, const QString &label)
    {
        setRadius(12);
        m_value = new Ui::Text({}, 1.55, QFont::DemiBold);
        m_suffix = new Ui::Text({}, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
        auto *top = new QHBoxLayout;
        top->setSpacing(7);
        top->addWidget(new Badge(icon, from, to));
        top->addWidget(new Ui::Text(label, 0.9, QFont::Normal, Ui::Text::Ink::Secondary), 1);
        auto *bottom = new QHBoxLayout;
        bottom->setSpacing(4);
        bottom->addWidget(m_value);
        bottom->addWidget(m_suffix, 0, Qt::AlignBaseline);
        bottom->addStretch(1);
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(14, 12, 14, 12);
        layout->setSpacing(8);
        layout->addLayout(top);
        layout->addLayout(bottom);
    }

    void set(const QString &value, const QString &suffix = {}, bool mono = false)
    {
        m_value->setFont(mono ? Theme::mono(1.35, QFont::DemiBold) : Theme::font(1.55, QFont::DemiBold));
        m_value->setTextIfChanged(value);
        m_suffix->setTextIfChanged(suffix);
        m_suffix->setVisible(!suffix.isEmpty());
        setAccessibleName(value + u' ' + suffix);
    }

private:
    Ui::Text *m_value;
    Ui::Text *m_suffix;
};

ConnectionPage::ConnectionPage(QWidget *configuration, QWidget *parent)
    : QWidget(parent)
{
    // ---- the hero: who, where it stands, what can be done
    m_hero = new Ui::Card;
    m_hero->setRadius(16);
    m_avatar = new Ui::Avatar(58);
    m_name = new Ui::Text({}, 1.65, QFont::Bold);
    m_name->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_pill = new Ui::Pill;
    m_stack = new Ui::Chip;
    m_primary = new Ui::Chip;
    m_primary->set(Icons::Name::Star, tr("Primary"));
    m_keepUp = new Ui::Chip;
    m_main = new Ui::Button({}, Ui::Button::Kind::Primary);
    m_main->setLarge(true);
    m_second = new Ui::Button({}, Ui::Button::Kind::Plain);
    m_second->setLarge(true);
    m_more = new Ui::IconButton(Icons::Name::More, tr("More"));
    connect(m_main, &QPushButton::clicked, this, [this] { act(true); });
    connect(m_second, &QPushButton::clicked, this, [this] { act(false); });
    connect(m_more, &QAbstractButton::clicked, this, &ConnectionPage::showMore);

    auto *facts = new QHBoxLayout;
    facts->setSpacing(6);
    facts->addWidget(m_pill);
    facts->addWidget(m_stack);
    facts->addWidget(m_primary);
    facts->addStretch(1);
    auto *who = new QVBoxLayout;
    who->setSpacing(6);
    // the hours beside the name, where there is room
    auto *title = new QHBoxLayout;
    title->setSpacing(10);
    title->addWidget(m_name);
    title->addWidget(m_keepUp, 0, Qt::AlignVCenter);
    title->addStretch(1);
    who->addLayout(title);
    who->addLayout(facts);
    auto *heroLayout = new QHBoxLayout(m_hero);
    heroLayout->setContentsMargins(20, 18, 18, 18);
    heroLayout->setSpacing(16);
    heroLayout->addWidget(m_avatar);
    heroLayout->addLayout(who, 1);
    heroLayout->addWidget(m_second);
    heroLayout->addWidget(m_main);
    heroLayout->addWidget(m_more);

    // ---- what it waits for, or why it stopped
    m_note = new Ui::Card;
    m_ring = new Ui::Ring(44);
    m_number = new Ui::Text({}, 2.6, QFont::Bold, Ui::Text::Ink::Tone);
    m_number->setTone(Tone::Input);
    m_noteTitle = new Ui::Text({}, 1.0, QFont::DemiBold);
    m_noteText = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Secondary);
    m_noteText->setWordWrap(true);
    m_noteText->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_code = new CodeEntry;
    m_code->hide();
    connect(m_code, &CodeEntry::answered, this, [this](const QString &id, const QString &code) {
        emit codeAnswered(id, code);
        fillNote(QDateTime::currentSecsSinceEpoch());
    });
    m_stopKeepUp = new Ui::Button(tr("Stop Trying"), Ui::Button::Kind::Plain);
    m_stopKeepUp->hide();
    connect(m_stopKeepUp, &QPushButton::clicked, this, [this] { emit keepUpStopped(m_row.id); });
    auto *noteWords = new QVBoxLayout;
    noteWords->setSpacing(3);
    noteWords->addWidget(m_noteTitle);
    noteWords->addWidget(m_noteText);
    noteWords->addWidget(m_code);
    auto *noteLayout = new QHBoxLayout(m_note);
    noteLayout->setContentsMargins(16, 12, 16, 12);
    noteLayout->setSpacing(14);
    noteLayout->addWidget(m_ring);
    noteLayout->addWidget(m_number);
    noteLayout->addLayout(noteWords, 1);
    noteLayout->addWidget(m_stopKeepUp, 0, Qt::AlignVCenter);

    // ---- the numbers
    m_tiles = new QWidget;
    m_uptime = new Tile(Icons::Name::Clock, QColor(0x34c759), QColor(0x30b0c7), tr("Connected for"));
    m_iface = new Tile(Icons::Name::Plug, QColor(0x5856d6), QColor(0x0a84ff), tr("Interface"));
    m_routes = new Tile(Icons::Name::Route, QColor(0xff9f0a), QColor(0xff6b3d), tr("Routes through the tunnel"));
    m_dns = new Tile(Icons::Name::Globe, QColor(0xaf52de), QColor(0xff375f), tr("Own DNS"));
    auto *tiles = new QHBoxLayout(m_tiles);
    tiles->setContentsMargins(0, 0, 0, 0);
    tiles->setSpacing(12);
    for (Tile *t : {m_uptime, m_iface, m_routes, m_dns})
        tiles->addWidget(t, 1);

    // ---- overview
    auto *routesCard = new Ui::Card;
    auto *copy = new Ui::Button(tr("Copy"), Ui::Button::Kind::Plain);
    connect(copy, &QPushButton::clicked, this, [this] { QGuiApplication::clipboard()->setText(m_row.routes.join(u'\n')); });
    auto *routesTop = new QHBoxLayout;
    routesTop->addWidget(heading(tr("Routes through the tunnel")), 1);
    routesTop->addWidget(copy);
    auto *chips = new QWidget;
    m_routeChips = new Ui::FlowLayout(chips, 6);
    m_noRoutes = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Faint);
    m_noRoutes->setWordWrap(true);
    m_allRoutes = new Ui::Button({}, Ui::Button::Kind::Link);
    m_allRoutes->setTone(std::nullopt);
    connect(m_allRoutes, &QPushButton::clicked, this, [this] { showTab(Routes); });
    m_domains = new Ui::Text;
    m_domains->setFont(Theme::mono());
    m_domains->setWordWrap(true);
    m_domains->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_servers = new Ui::Text;
    m_servers->setFont(Theme::mono());
    m_servers->setWordWrap(true);
    m_servers->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_scope = new Ui::Text;
    m_scope->setWordWrap(true);
    auto *dns = new QGridLayout;
    dns->setHorizontalSpacing(14);
    dns->setVerticalSpacing(7);
    const auto key = [](const QString &text) { return new Ui::Text(text, 0.95, QFont::Normal, Ui::Text::Ink::Secondary); };
    dns->addWidget(key(tr("Domains")), 0, 0, Qt::AlignTop);
    dns->addWidget(m_domains, 0, 1);
    dns->addWidget(key(tr("Servers")), 1, 0, Qt::AlignTop);
    dns->addWidget(m_servers, 1, 1);
    dns->addWidget(key(tr("Reach")), 2, 0, Qt::AlignTop);
    dns->addWidget(m_scope, 2, 1);
    dns->setColumnStretch(1, 1);
    auto *left = new QVBoxLayout(routesCard);
    left->setContentsMargins(16, 14, 16, 16);
    left->setSpacing(10);
    left->addLayout(routesTop);
    left->addWidget(chips);
    left->addWidget(m_noRoutes);
    left->addWidget(m_allRoutes, 0, Qt::AlignLeft);
    left->addSpacing(6);
    left->addWidget(heading(tr("DNS")));
    left->addLayout(dns);
    left->addStretch(1);

    auto *historyCard = new Ui::Card;
    m_timeline = new QVBoxLayout;
    m_timeline->setSpacing(6);
    m_offered = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Secondary);
    m_offered->setWordWrap(true);
    m_dropped = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Secondary);
    m_dropped->setWordWrap(true);
    auto *right = new QVBoxLayout(historyCard);
    right->setContentsMargins(16, 14, 16, 16);
    right->setSpacing(10);
    right->addWidget(heading(tr("Activity")));
    right->addLayout(m_timeline);
    right->addSpacing(6);
    right->addWidget(heading(tr("What the server offered")));
    right->addWidget(m_offered);
    right->addWidget(m_dropped);
    right->addStretch(1);

    auto *overview = new QWidget;
    auto *columns = new QHBoxLayout(overview);
    columns->setContentsMargins(0, 0, 0, 0);
    columns->setSpacing(12);
    columns->addWidget(routesCard, 5);
    columns->addWidget(historyCard, 4);

    // ---- routes
    auto *routesPage = new Ui::Card;
    m_installedTitle = heading({});
    m_leftOutTitle = heading({});
    m_routesNote = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Secondary);
    m_routesNote->setWordWrap(true);
    auto *installed = new QWidget;
    m_installed = new Ui::FlowLayout(installed, 6);
    auto *leftOut = new QWidget;
    m_leftOut = new Ui::FlowLayout(leftOut, 6);
    auto *routesLayout = new QVBoxLayout(routesPage);
    routesLayout->setContentsMargins(16, 14, 16, 16);
    routesLayout->setSpacing(10);
    routesLayout->addWidget(m_routesNote);
    routesLayout->addWidget(m_installedTitle);
    routesLayout->addWidget(installed);
    routesLayout->addSpacing(6);
    routesLayout->addWidget(m_leftOutTitle);
    routesLayout->addWidget(leftOut);
    routesLayout->addStretch(1);

    m_log = new LogView;

    m_tabs = new Ui::Segmented({tr("Overview"), tr("Routes"), tr("Log"), tr("Configuration")});
    m_pages = new QStackedWidget;
    m_pages->addWidget(scrolling(overview));
    m_pages->addWidget(scrolling(routesPage));
    m_pages->addWidget(m_log);
    m_pages->addWidget(configuration ? configuration : new QWidget);
    connect(m_tabs, &Ui::Segmented::currentChanged, this, [this](int i) {
        m_pages->setCurrentIndex(i);
        // the form has the room the note and the numbers took
        const qint64 now = QDateTime::currentSecsSinceEpoch();
        fillNote(now);
        fillTiles(now);
        emit tabChanged(Tab(i));
    });

    // ---- the sign-in's page, when the user is needed there
    m_signIn = new QWidget;
    auto *signInTitle = new Ui::Text(tr("Sign-In Page"), 1.0, QFont::DemiBold);
    auto *giveUp = new Ui::Button(tr("Cancel Sign-In"), Ui::Button::Kind::Link);
    giveUp->setTone(Tone::Failed);
    connect(giveUp, &QPushButton::clicked, this, [this] { emit signInCancelled(m_signInId); });
    auto *signInTop = new QHBoxLayout;
    signInTop->addWidget(signInTitle);
    signInTop->addStretch(1);
    signInTop->addWidget(giveUp);
    m_signInLayout = new QVBoxLayout(m_signIn);
    m_signInLayout->setContentsMargins(0, 0, 0, 0);
    m_signInLayout->setSpacing(8);
    m_signInLayout->addLayout(signInTop);
    m_signIn->hide();

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(22, 18, 22, 20);
    layout->setSpacing(14);
    layout->addWidget(m_hero);
    layout->addWidget(m_note);
    layout->addWidget(m_tiles);
    layout->addWidget(m_signIn, 1);
    layout->addWidget(m_tabs, 0, Qt::AlignLeft);
    layout->addWidget(m_pages, 1);
}

void ConnectionPage::setSignIn(const QString &profileId, QWidget *view)
{
    m_signInId = profileId;
    if (view != m_signInView) {
        m_signInView = view;
        if (view) {
            m_signInLayout->addWidget(view, 1);
            // the login is over: back to the tabs
            connect(view, &QObject::destroyed, this, &ConnectionPage::placeSignIn, Qt::QueuedConnection);
        }
    }
    placeSignIn();
}

bool ConnectionPage::showsSignIn() const
{
    return m_signInView && !m_row.id.isEmpty() && m_row.id == m_signInId;
}

void ConnectionPage::placeSignIn()
{
    const bool signIn = showsSignIn();
    const bool ours = !m_row.id.isEmpty();
    m_signIn->setVisible(signIn);
    m_tabs->setVisible(ours && !signIn);
    m_pages->setVisible(ours && !signIn);
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    fillNote(now);
    fillTiles(now);
    // "Show Sign-In" has nothing more to show
    if (m_mainAction == u"signin")
        m_main->setVisible(!signIn);
}

void ConnectionPage::focusCode()
{
    if (m_row.needsCode())
        m_code->focusField();
}

void ConnectionPage::showTab(Tab tab)
{
    m_tabs->setCurrent(tab);
}

ConnectionPage::Tab ConnectionPage::tab() const
{
    return Tab(m_tabs->current());
}

void ConnectionPage::setRow(const ConnectionRow &row, const AppState &state, const QList<Activity::Event> &events,
                            qint64 now)
{
    m_row = row;
    // the same tab for the next one, which only what TunnelDeck only sees lacks
    if (row.id.isEmpty())
        showTab(Overview);
    fillHero(state, now);
    fillNote(now);
    fillTiles(now);
    fillOverview(events);
    fillRoutes();
    m_log->setProfile(row.id);
    // what TunnelDeck only sees has nothing more to show
    placeSignIn();
}

void ConnectionPage::fillHero(const AppState &state, qint64 now)
{
    const ConnectionRow &row = m_row;
    const Tone tone = Describe::tone(row);
    m_avatar->set(Describe::initials(row, state), Describe::key(row), row.id.isEmpty());
    m_name->setTextIfChanged(Describe::name(row));
    m_pill->set(tone, Describe::brief(row, now));
    m_pill->setToolTip(Describe::status(row));
    m_stack->set(std::nullopt, row.iface.isEmpty() ? row.stack : tr("%1 · %2", "type · interface").arg(row.stack, row.iface));
    m_primary->setVisible(row.primary);
    const KeepUpInfo &keep = row.keepUp;
    m_keepUp->setVisible(keep.has);
    if (keep.has) {
        m_keepUp->set(Icons::Name::Clock, tr("%1 to %2", "kept up from a time to another").arg(keep.from, keep.to));
        m_keepUp->setToolTip(tr("Kept connected: connected again should it drop between %1 and %2, on %3. "
                                "Change it under Configuration.")
                                 .arg(keep.from, keep.to, keep.days));
    }
    m_hero->setWash(row.id.isEmpty() ? QString() : Describe::key(row), 0.18);
    m_hero->setGlow(tone == Tone::Idle ? std::nullopt : std::optional(tone));

    // what the buttons do now
    QString main;
    QString second;
    if (row.pending) {
        if (row.kind == u"cisco" && !row.pendingText.isEmpty())
            main = u"signin"_s;
    } else if (row.needsCode()) {
        // the code goes in the note under it
        main = u"disconnect"_s;
    } else if (row.managed && row.failed()) {
        main = u"connect"_s;
        second = u"dismiss"_s;
    } else if (row.managed) {
        main = u"disconnect"_s;
    } else if (row.connectable()) {
        main = u"connect"_s;
    }
    m_mainAction = main;
    m_secondAction = second;
    const auto dress = [&](Ui::Button *b, const QString &action, bool first) {
        b->setVisible(!action.isEmpty());
        if (action == u"connect") {
            b->setText(row.failed() ? tr("Connect Again") : tr("Connect"));
            b->setKind(Ui::Button::Kind::Primary);
            b->setTone(std::nullopt);
            b->setGlyph(row.failed() ? Icons::Name::Refresh : Icons::Name::Power);
        } else if (action == u"disconnect") {
            b->setText(tr("Disconnect"));
            b->setKind(first ? Ui::Button::Kind::Tinted : Ui::Button::Kind::Plain);
            b->setTone(first ? std::optional(Tone::Failed) : std::nullopt);
            b->setGlyph(first ? std::optional(Icons::Name::Power) : std::nullopt);
            b->setEnabled(row.session != u"disconnecting");
        } else if (action == u"dismiss") {
            b->setText(tr("Dismiss"));
            b->setKind(Ui::Button::Kind::Plain);
            b->setTone(std::nullopt);
            b->setGlyph(std::nullopt);
        } else if (action == u"signin") {
            b->setText(tr("Show Sign-In"));
            b->setKind(Ui::Button::Kind::Tinted);
            b->setTone(Tone::Input);
            b->setGlyph(Icons::Name::Expand);
        }
        if (action != u"disconnect")
            b->setEnabled(true);
        b->updateGeometry();
    };
    dress(m_main, main, true);
    dress(m_second, second, false);
}

void ConnectionPage::fillNote(qint64 now)
{
    const ConnectionRow &row = m_row;
    const KeepUpInfo &keep = row.keepUp;
    std::optional<Tone> tone;
    QString title;
    QString text;
    bool ring = false;
    bool stop = false;
    QString number;
    if (row.pending && !row.approveNumber.isEmpty()) {
        tone = Tone::Input;
        number = row.approveNumber;
        title = tr("Approve the sign-in on your phone");
        text = tr("Type this number in your authenticator app.");
    } else if (row.pending && row.pendingNeedsUser) {
        tone = Tone::Input;
        title = tr("The sign-in needs you");
        text = row.pendingText == title ? QString() : row.pendingText;
        if (text.isEmpty() && showsSignIn())
            text = tr("Finish signing in on the page below.");
    } else if (row.needsCode()) {
        tone = Tone::Input;
        ring = true;
        title = tr("%1 asks for a one-time code").arg(Describe::name(row));
        m_code->ask(row.id, row.codeUntil, now);
        const qint64 left = qMax<qint64>(0, row.codeUntil - now);
        if (m_code->sent())
            text = tr("Code sent: waiting for the server to take it.");
        else if (left > 0)
            text = tr("Type the code sent to you, or shown by your authenticator app: %n second(s) left.", nullptr,
                      int(left));
        else
            text = tr("The time to give the code ran out.");
    } else if (keep.retrying()) {
        // on its way back in its hours
        tone = Tone::Again;
        stop = true;
        // the attempt under way, or the next one
        const int attempt = keep.phase == KeepUpInfo::Phase::Waiting ? keep.attempt + 1 : keep.attempt;
        const int failures = attempt - 1;
        title = keep.droppedAt > 0 ? tr("Dropped at %1: connecting it again").arg(clock(keep.droppedAt))
                                   : tr("Connecting it for its hours");
        if (keep.phase == KeepUpInfo::Phase::Trying)
            text = tr("Attempt %1 of %2 under way.").arg(attempt).arg(keep.attempts);
        else if (keep.offline)
            text = tr("Attempt %1 of %2 once there is a network.").arg(attempt).arg(keep.attempts);
        else
            text = tr("Attempt %1 of %2 in %3.")
                       .arg(attempt)
                       .arg(keep.attempts)
                       .arg(Describe::duration(qMax<qint64>(0, keep.next - now)));
        if (!keep.why.isEmpty() && (failures > 0 || keep.droppedAt > 0))
            text += u'\n'
                    + (failures > 0 ? tr("The last attempt failed: %1").arg(keep.why)
                                    : tr("Why it dropped: %1").arg(keep.why));
    } else if (keep.phase == KeepUpInfo::Phase::GaveUp && !row.pending && !row.connected()) {
        tone = Tone::Failed;
        title = tr("It stays disconnected");
        if (keep.refused)
            text = tr("The gateway refused the credentials, so it is not tried again: check them in 1Password, "
                      "then connect it.");
        else
            text = tr("%n attempt(s) to connect it again failed, the last at %1: %2", nullptr, keep.attempt)
                       .arg(clock(keep.lastTry), keep.why);
    } else if (keep.phase == KeepUpInfo::Phase::Paused && !row.pending && !row.connected()) {
        tone = row.failed() ? Tone::Failed : Tone::Idle;
        title = row.failed() ? tr("The connection failed") : tr("Not connected");
        text = row.failed() ? row.detail + u'\n' : QString();
        text += tr("Left alone until %1, when its hours end.").arg(keep.to);
    } else if (row.managed && row.expired() && !row.pending) {
        tone = Tone::Warning;
        title = tr("The session expired");
        text = tr("Connect again to sign in. %1").arg(row.detail).trimmed();
    } else if (row.managed && row.failed() && !row.pending) {
        tone = Tone::Failed;
        title = tr("The connection failed");
        text = row.detail;
    } else if (!row.warnings.isEmpty()) {
        tone = Tone::Warning;
        title = tr("Not everything could be put in place");
        text = row.warnings.join(u'\n');
    } else if (row.discovery && row.connected()) {
        tone = Tone::Busy;
        title = tr("Discovering");
        text = tr("Nothing was put in place: see what the server offers under Routes.");
    } else if (row.external && !row.id.isEmpty()) {
        tone = Tone::Idle;
        title = tr("Connected outside TunnelDeck");
        text = tr("Your scripts or another app opened it. Disconnect it there before connecting it here.");
    } else if (row.external) {
        tone = Tone::Idle;
        title = tr("A VPN without a profile");
        text = tr("Another app opened it; TunnelDeck only shows it.");
    } else if (!row.managed && !row.pending) {
        tone = Tone::Idle;
        title = tr("Not connected");
        text = tr("Its routes and DNS go in place when it connects, and come out when it disconnects.");
    }
    m_code->setVisible(row.needsCode());
    m_stopKeepUp->setVisible(stop);
    // what waits for the user stays in sight over the form too
    m_note->setVisible(tone.has_value() && (tab() != Configuration || *tone == Tone::Input));
    if (!tone)
        return;
    m_note->setToneFill(*tone == Tone::Idle ? std::nullopt : tone);
    m_note->setSurface(*tone == Tone::Idle);
    m_ring->setVisible(ring);
    if (ring) {
        const qint64 left = qMax<qint64>(0, row.codeUntil - now);
        m_ring->set(left, qMax<qint64>(left, 90), tr("%1s", "seconds left").arg(left));
    }
    m_number->setVisible(!number.isEmpty());
    m_number->setTextIfChanged(number);
    m_noteTitle->setTextIfChanged(title);
    m_noteText->setTextIfChanged(text);
    m_noteText->setVisible(!text.isEmpty());
}

QString ConnectionPage::noteTitle() const
{
    return m_note->isHidden() ? QString() : m_noteTitle->text();
}

QString ConnectionPage::noteText() const
{
    return m_noteText->isHidden() ? QString() : m_noteText->text();
}

void ConnectionPage::fillTiles(qint64 now)
{
    const ConnectionRow &row = m_row;
    const bool live = row.managed && (row.connected() || row.session == u"reconnecting");
    m_tiles->setVisible(live && tab() != Configuration && !showsSignIn());
    if (!live)
        return;
    const qint64 up = row.since > 0 ? now - row.since : 0;
    m_uptime->set(Describe::duration(up));
    m_iface->set(row.iface.isEmpty() ? tr("None") : row.iface, {}, !row.iface.isEmpty());
    const int offered = int(row.offeredRoutes.size());
    m_routes->set(QString::number(row.routes.size()),
                  offered > 0 ? tr("of %n offered", nullptr, offered) : QString());
    m_dns->set(QString::number(row.dnsDomains.size()), tr("domain(s)", nullptr, int(row.dnsDomains.size())));
}

void ConnectionPage::fillOverview(const QList<Activity::Event> &events)
{
    const ConnectionRow &row = m_row;
    const QStringList glance = row.routes.mid(0, RoutesAtAGlance);
    if (glance != m_routesShown) {
        m_routesShown = glance;
        fillChips(m_routeChips, glance);
    }
    m_noRoutes->setTextIfChanged(row.connected() ? tr("No routes through the tunnel.")
                                                 : tr("Nothing goes through the tunnel while it is down."));
    m_noRoutes->setVisible(row.routes.isEmpty());
    const qsizetype more = row.routes.size() - glance.size();
    m_allRoutes->setVisible(more > 0);
    m_allRoutes->setText(tr("Show all %n route(s)", nullptr, int(row.routes.size())));

    m_domains->setTextIfChanged(row.dnsDomains.isEmpty() ? tr("None") : row.dnsDomains.join(u", "_s));
    m_servers->setTextIfChanged(row.offeredDns.isEmpty() ? tr("Not reported") : row.offeredDns.join(u" · "_s));
    m_scope->setTextIfChanged(row.dnsDomains.isEmpty()
                                  ? tr("Your DNS is untouched.")
                                  : tr("Only these domains; the rest of your DNS stays with your network."));

    if (events.size() != m_eventsShown.size()
        || (!events.isEmpty() && events.last().text != m_eventsShown.last().text)) {
        m_eventsShown = events;
        Ui::clear(m_timeline);
        const QDate today = QDate::currentDate();
        // newest first, the last few
        const qsizetype from = qMax<qsizetype>(0, events.size() - 8);
        for (qsizetype i = events.size() - 1; i >= from; --i) {
            const Activity::Event &e = events[i];
            const QDateTime at = QDateTime::fromSecsSinceEpoch(e.at);
            const QString when = at.date() == today ? QLocale().toString(at.time(), QLocale::ShortFormat)
                                                    : QLocale().toString(at, QLocale::ShortFormat);
            auto *line = new QHBoxLayout;
            line->setSpacing(9);
            auto *time = new Ui::Text(when, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
            time->setMinimumWidth(QFontMetrics(time->font()).horizontalAdvance(u"00:00 MM"_s));
            auto *dot = new Ui::Dot;
            dot->set(e.tone, e.tone == Tone::Idle);
            auto *what = new Ui::Text(e.text, 0.95);
            what->setWordWrap(true);
            line->addWidget(time, 0, Qt::AlignTop);
            line->addWidget(dot, 0, Qt::AlignVCenter);
            line->addWidget(what, 1);
            m_timeline->addLayout(line);
        }
        if (events.isEmpty())
            m_timeline->addWidget(new Ui::Text(tr("Nothing yet since the app started."), 0.95, QFont::Normal,
                                               Ui::Text::Ink::Faint));
    }

    QStringList offered;
    const int count = int(row.offeredRoutes.size());
    if (count > 0) {
        const auto taken = std::count_if(row.offeredRoutes.begin(), row.offeredRoutes.end(),
                                         [&row](const QString &r) { return row.routes.contains(r); });
        offered.append(tr("%n route(s), %1 of them taken: the profile says what goes through the tunnel.", nullptr, count)
                           .arg(taken));
    }
    if (!row.offeredDomains.isEmpty())
        offered.append(tr("DNS for %1.").arg(row.offeredDomains.join(u", "_s)));
    if (row.offeredEverything)
        offered.append(tr("It also asked for all the traffic, which is never followed."));
    if (offered.isEmpty())
        offered.append(row.connected() ? tr("Nothing reported.") : tr("Nothing yet."));
    m_offered->setTextIfChanged(offered.join(u'\n'));
    m_dropped->setVisible(!row.dropped.isEmpty());
    m_dropped->setTextIfChanged(tr("Left out of its configuration file: %1.").arg(row.dropped.join(u", "_s)));
}

void ConnectionPage::fillRoutes()
{
    const ConnectionRow &row = m_row;
    QStringList leftOut;
    for (const QString &r : row.offeredRoutes) {
        if (!row.routes.contains(r))
            leftOut.append(r);
    }
    if (row.routes != m_installedShown) {
        m_installedShown = row.routes;
        fillChips(m_installed, row.routes);
    }
    if (leftOut != m_leftOutShown) {
        m_leftOutShown = leftOut;
        fillChips(m_leftOut, leftOut);
    }
    m_installedTitle->setTextIfChanged(tr("Through the tunnel (%1)").arg(row.routes.size()));
    m_leftOutTitle->setTextIfChanged(tr("Offered by the server and left out (%1)").arg(leftOut.size()));
    m_leftOutTitle->setVisible(!leftOut.isEmpty());
    QString note;
    if (row.discovery)
        note = tr("Discovery: nothing was put in place. These are what the server offers.");
    else if (!row.connected())
        note = tr("Routes go in place when it connects.");
    else
        note = tr("Only the networks the profile lists go through the tunnel; the rest stays on your network.");
    if (row.offeredEverything)
        note += u' ' + tr("The server also asked for all the traffic, which is never followed.");
    m_routesNote->setTextIfChanged(note);
}

void ConnectionPage::act(bool main)
{
    const QString action = main ? m_mainAction : m_secondAction;
    const QString id = m_row.id;
    if (action == u"connect")
        emit connectRequested(id);
    else if (action == u"disconnect" || action == u"dismiss")
        emit disconnectRequested(id);
    else if (action == u"signin")
        emit signInRequested(id);
}

void ConnectionPage::showMore()
{
    QMenu menu(this);
    QAction *routes = menu.addAction(tr("Copy Routes"));
    routes->setEnabled(!m_row.routes.isEmpty());
    connect(routes, &QAction::triggered, this, [this] { QGuiApplication::clipboard()->setText(m_row.routes.join(u'\n')); });
    connect(menu.addAction(tr("Copy Status")), &QAction::triggered, this,
            [this] { QGuiApplication::clipboard()->setText(Describe::name(m_row) + u": "_s + Describe::status(m_row)); });
    if (!m_row.id.isEmpty()) {
        menu.addSeparator();
        connect(menu.addAction(tr("Show Log")), &QAction::triggered, this, [this] { showTab(Log); });
        connect(menu.addAction(tr("Edit Configuration")), &QAction::triggered, this,
                [this] { showTab(Configuration); });
    }
    menu.exec(m_more->mapToGlobal(QPoint(0, m_more->height() + 4)));
}
