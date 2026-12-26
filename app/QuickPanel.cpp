#include "QuickPanel.h"

#include "Describe.h"
#include "HealthPage.h"
#include "Platform.h"
#include "ServiceInstaller.h"
#include "StarPrompt.h"
#include "UpdateCheck.h"

#include <QApplication>
#include <QCursor>
#include <QDateTime>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QPainter>
#include <QPainterPath>
#include <QScreen>
#include <QScrollArea>
#include <QVBoxLayout>

using namespace std::chrono_literals;
using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

constexpr int Width = 384;
constexpr int Radius = 14;

// The app's own mark, white on its colors.
class AppMark : public QWidget
{
public:
    AppMark()
    {
        setFixedSize(30, 30);
    }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        QLinearGradient g(0, 0, width(), height());
        g.setColorAt(0, QColor(0x5e5ce6));
        g.setColorAt(0.55, QColor(0x0a84ff));
        g.setColorAt(1, QColor(0x30d0c8));
        p.setPen(Qt::NoPen);
        p.setBrush(g);
        p.drawRoundedRect(QRectF(rect()), 9, 9);
        p.drawPixmap(QPointF(6, 6), Icons::pixmap(Icons::Name::Shield, Qt::white, 18, devicePixelRatioF()));
    }
};

qint64 now()
{
    return QDateTime::currentSecsSinceEpoch();
}

} // namespace

// ---- ConnectionTile

ConnectionTile::ConnectionTile(bool primary, QWidget *parent)
    : Ui::Card(parent)
    , m_primary(primary)
{
    setClickable(true);
    setFlat(!primary);
    setRadius(primary ? 13 : 10);

    m_avatar = new Ui::Avatar(34);
    m_name = new Ui::Text({}, 1.02, QFont::DemiBold);
    m_line = new Ui::Text({}, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
    // a long reason goes on another line rather than off the panel
    m_line->setWordWrap(true);
    m_name->setWordWrap(true);
    m_switch = new Ui::Switch;
    m_retry = new Ui::Button(tr("Try Again"), Ui::Button::Kind::Tinted);
    m_retry->setGlyph(Icons::Name::Refresh);
    // a failure the user is done with: back to its switch
    m_dismiss = new Ui::IconButton(Icons::Name::Close, tr("Dismiss"));
    m_dot = new Ui::Dot;
    m_bar = new Ui::ActivityBar;
    connect(m_switch, &QAbstractButton::clicked, this, [this](bool on) {
        if (on)
            emit connectRequested(m_row.id);
        else
            emit disconnectRequested(m_row.id);
    });
    connect(m_retry, &QPushButton::clicked, this, [this] { emit connectRequested(m_row.id); });
    connect(m_dismiss, &QAbstractButton::clicked, this, [this] { emit disconnectRequested(m_row.id); });
    connect(this, &Ui::Card::clicked, this, [this] { emit opened(Describe::key(m_row)); });

    // what it waits for
    m_extra = new QWidget;
    m_ring = new Ui::Ring(24);
    m_extraText = new Ui::Text({}, 0.92, QFont::DemiBold, Ui::Text::Ink::Tone);
    m_extraText->setTone(Tone::Input);
    m_number = new Ui::Text({}, 1.7, QFont::Bold, Ui::Text::Ink::Tone);
    m_number->setTone(Tone::Input);
    m_action = new Ui::Button({}, Ui::Button::Kind::Tinted);
    m_action->setTone(Tone::Input);
    connect(m_action, &QPushButton::clicked, this, [this] {
        if (m_actionKind == u"code")
            emit codeRequested(m_row.id);
        else if (m_actionKind == u"signin")
            emit signInRequested(m_row.id);
    });
    auto *extra = new QHBoxLayout(m_extra);
    extra->setContentsMargins(0, 2, 0, 0);
    extra->setSpacing(8);
    extra->addWidget(m_ring);
    extra->addWidget(m_number);
    extra->addWidget(m_extraText);
    extra->addStretch(1);
    extra->addWidget(m_action);

    auto *words = new QVBoxLayout;
    words->setSpacing(1);
    words->addWidget(m_name);
    words->addWidget(m_line);
    auto *top = new QHBoxLayout;
    top->setSpacing(11);
    top->addWidget(m_avatar);
    top->addLayout(words, 1);
    top->addWidget(m_switch);
    top->addWidget(m_retry);
    top->addWidget(m_dismiss);
    top->addWidget(m_dot);

    auto *layout = new QVBoxLayout(this);
    layout->setSpacing(6);
    layout->addLayout(top);
    if (primary) {
        m_facts = new QWidget;
        auto *facts = new Ui::FlowLayout(m_facts, 6);
        m_pill = new Ui::Pill;
        m_iface = new Ui::Chip;
        m_routes = new Ui::Chip;
        m_domain = new Ui::Chip;
        facts->addWidget(m_pill);
        facts->addWidget(m_iface);
        facts->addWidget(m_routes);
        facts->addWidget(m_domain);
        layout->setContentsMargins(14, 13, 14, 13);
        layout->addWidget(m_facts);
    } else {
        layout->setContentsMargins(10, 8, 10, 8);
    }
    auto *below = new QVBoxLayout;
    below->setContentsMargins(primary ? 0 : 34 + 11, 0, 0, 0);
    below->setSpacing(6);
    below->addWidget(m_bar);
    below->addWidget(m_extra);
    layout->addLayout(below);
}

void ConnectionTile::set(const ConnectionRow &row, const AppState &state, qint64 now)
{
    m_row = row;
    const Tone tone = Describe::tone(row);
    const QString key = Describe::key(row);
    m_avatar->set(Describe::initials(row, state), key, row.id.isEmpty());
    m_name->setTextIfChanged(Describe::name(row));
    setAccessibleName(Describe::name(row) + u", "_s + Describe::brief(row, now));
    setToolTip(Describe::status(row));
    if (m_primary) {
        setWash(key, 0.15);
        m_line->setInk(Ui::Text::Ink::Secondary);
        m_line->setTextIfChanged(tr("%1 · primary", "type · primary").arg(row.stack));
        m_pill->set(tone, Describe::brief(row, now));
        m_iface->set(Icons::Name::Plug, row.iface);
        m_iface->setVisible(!row.iface.isEmpty() && row.connected());
        m_routes->set(Icons::Name::Route, tr("%n route(s)", nullptr, int(row.routes.size())));
        m_routes->setVisible(row.managed && row.connected());
        m_domain->set(Icons::Name::Globe, row.dnsDomains.value(0));
        m_domain->setVisible(!row.dnsDomains.isEmpty() && row.connected());
    } else {
        const QString brief = Describe::brief(row, now);
        QStringList parts{brief};
        if (row.connected() && !row.stack.isEmpty())
            parts.append(row.stack);
        m_line->setTextIfChanged(parts.join(u" · "_s));
        if (tone == Tone::Idle)
            m_line->setInk(Ui::Text::Ink::Secondary);
        else
            m_line->setTone(tone);
    }
    // what waits for the user lights up
    setToneFill(tone == Tone::Input ? std::optional(Tone::Input) : std::nullopt);

    const bool external = row.external || row.id.isEmpty();
    const bool over = row.managed && row.failed() && !row.pending;
    m_dot->setVisible(external);
    m_dot->set(Tone::Up);
    m_retry->setVisible(over && !external);
    m_dismiss->setVisible(over && !external);
    m_dismiss->setAccessibleName(tr("Dismiss the failure of %1").arg(Describe::name(row)));
    m_switch->setVisible(!external && !over);
    m_switch->setCheckedQuietly((row.managed && !row.failed()) || row.pending);
    m_switch->setBusy(row.busy() || row.pending);
    m_switch->setEnabled(!row.pending && row.session != u"disconnecting" && (row.managed || row.connectable()));
    m_switch->setAccessibleName(tr("Connect %1").arg(Describe::name(row)));
    m_bar->setVisible(tone == Tone::Busy || tone == Tone::Again);

    // a code, a number, a sign-in that needs its window
    m_actionKind.clear();
    bool extra = false;
    m_ring->hide();
    m_number->hide();
    m_extraText->hide();
    if (row.needsCode()) {
        extra = true;
        const qint64 left = qMax<qint64>(0, row.codeUntil - now);
        m_ring->set(left, qMax<qint64>(left, 90), {});
        m_ring->show();
        m_extraText->setTextIfChanged(left > 0 ? tr("%n s left", nullptr, int(left)) : tr("Time is up"));
        m_extraText->show();
        m_actionKind = u"code"_s;
        m_action->setText(tr("Enter Code"));
        m_action->setGlyph(Icons::Name::Key);
    } else if (row.pending && !row.approveNumber.isEmpty()) {
        extra = true;
        m_extraText->setTextIfChanged(tr("Type it on your phone"));
        m_extraText->show();
        m_number->setTextIfChanged(row.approveNumber);
        m_number->show();
    } else if (row.pending && row.pendingNeedsUser && row.kind == u"cisco") {
        extra = true;
        m_actionKind = u"signin"_s;
        m_action->setText(tr("Show Sign-In"));
        m_action->setGlyph(Icons::Name::Expand);
    }
    m_action->setVisible(!m_actionKind.isEmpty());
    m_extra->setVisible(extra);
}

// ---- QuickPanel

QuickPanel::QuickPanel(QWidget *parent)
    : QWidget(parent, Platform::trayPanelFlags())
{
    setAttribute(Qt::WA_TranslucentBackground);
    // on a Mac a tool window goes with its app; this one decides for itself,
    // to stay while another app asks to approve the reading of a credential
    setAttribute(Qt::WA_MacAlwaysShowToolWindow);
    setFixedWidth(Width);
    setAccessibleName(u"TunnelDeck"_s);

    // ---- the top
    auto *title = new Ui::Text(u"TunnelDeck"_s, 1.08, QFont::Bold);
    m_summary = new Ui::Text({}, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
    auto *open = new Ui::IconButton(Icons::Name::Expand, tr("Open TunnelDeck"));
    connect(open, &QAbstractButton::clicked, this, [this] {
        giveWay();
        emit openRequested({});
    });
    auto *words = new QVBoxLayout;
    words->setSpacing(0);
    words->addWidget(title);
    words->addWidget(m_summary);
    auto *head = new QHBoxLayout;
    head->setContentsMargins(6, 0, 0, 4);
    head->setSpacing(10);
    head->addWidget(new AppMark);
    head->addLayout(words, 1);
    head->addWidget(open);

    // ---- the service, when it needs a hand
    m_service = new Ui::Card;
    m_service->setRadius(11);
    m_serviceText = new Ui::Text({}, 0.92);
    m_serviceText->setWordWrap(true);
    m_serviceButton = new Ui::Button({}, Ui::Button::Kind::Tinted);
    connect(m_serviceButton, &QPushButton::clicked, this, [this] {
        hide();
        emit installRequested();
    });
    auto *service = new QHBoxLayout(m_service);
    service->setContentsMargins(12, 9, 10, 9);
    service->addWidget(m_serviceText, 1);
    service->addWidget(m_serviceButton);

    m_primary = new ConnectionTile(true);
    wire(m_primary);

    // ---- the rest
    m_sectionHeader = new QWidget;
    auto *section = new QHBoxLayout(m_sectionHeader);
    section->setContentsMargins(8, 8, 8, 0);
    auto *label = new Ui::Text(tr("Connections").toUpper(), 0.8, QFont::DemiBold, Ui::Text::Ink::Faint);
    m_sectionCount = new Ui::Text({}, 0.85, QFont::Normal, Ui::Text::Ink::Faint);
    section->addWidget(label, 1);
    section->addWidget(m_sectionCount);

    m_rowsBox = new QWidget;
    m_rows = new QVBoxLayout(m_rowsBox);
    m_rows->setContentsMargins(0, 0, 0, 0);
    m_rows->setSpacing(2);
    m_scroll = new QScrollArea;
    m_scroll->setWidget(m_rowsBox);
    m_scroll->setWidgetResizable(true);
    m_scroll->setFrameShape(QFrame::NoFrame);
    m_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_scroll->viewport()->setAutoFillBackground(false);
    m_rowsBox->setAutoFillBackground(false);

    // ---- what dead tunnels left behind
    m_leftovers = new Ui::Card;
    m_leftovers->setToneFill(Tone::Warning);
    m_leftovers->setRadius(11);
    m_leftoversTitle = new Ui::Text({}, 0.95, QFont::DemiBold, Ui::Text::Ink::Tone);
    m_leftoversTitle->setTone(Tone::Warning);
    m_leftoversText = new Ui::Text({}, 0.88, QFont::Normal, Ui::Text::Ink::Secondary);
    m_leftoversText->setWordWrap(true);
    auto *review = new Ui::Button(tr("Review"), Ui::Button::Kind::Tinted);
    review->setTone(Tone::Warning);
    connect(review, &QPushButton::clicked, this, [this] {
        hide();
        emit healthRequested();
    });
    auto *leftWords = new QVBoxLayout;
    leftWords->setSpacing(1);
    leftWords->addWidget(m_leftoversTitle);
    leftWords->addWidget(m_leftoversText);
    auto *leftovers = new QHBoxLayout(m_leftovers);
    leftovers->setContentsMargins(12, 9, 10, 9);
    leftovers->setSpacing(10);
    leftovers->addLayout(leftWords, 1);
    leftovers->addWidget(review);

    // ---- a newer version, when one came out
    m_update = new UpdateStrip(true);
    connect(m_update, &UpdateStrip::shownChanged, this, &QuickPanel::fit);
    connect(m_update->button(), &QPushButton::clicked, this, &QWidget::hide);

    // ---- the one request, once all is quiet
    m_star = new StarStrip(true);
    connect(m_star, &StarStrip::shownChanged, this, &QuickPanel::fit);
    connect(m_star->button(), &QPushButton::clicked, this, &QWidget::hide);

    // ---- the bottom
    m_footer = new QWidget;
    auto *openWindow = new Ui::Button(tr("Open TunnelDeck"), Ui::Button::Kind::Link);
    openWindow->setGlyph(Icons::Name::Expand);
    connect(openWindow, &QPushButton::clicked, this, [this] {
        giveWay();
        emit openRequested({});
    });
    auto *settings = new Ui::Button(tr("Settings"), Ui::Button::Kind::Link);
    settings->setGlyph(Icons::Name::Gear);
    connect(settings, &QPushButton::clicked, this, [this] {
        giveWay();
        emit settingsRequested();
    });
    auto *quit = new Ui::Button(tr("Quit"), Ui::Button::Kind::Link);
    quit->setGlyph(Icons::Name::Power);
    quit->setToolTip(tr("The tunnels stay up"));
    connect(quit, &QPushButton::clicked, this, [this] {
        hide();
        emit quitRequested();
    });
    auto *foot = new QHBoxLayout(m_footer);
    foot->setContentsMargins(8, 8, 8, 8);
    foot->addWidget(openWindow);
    foot->addWidget(settings);
    foot->addStretch(1);
    foot->addWidget(quit);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(10, 14, 10, 0);
    layout->setSpacing(8);
    layout->addLayout(head);
    layout->addWidget(m_service);
    layout->addWidget(m_primary);
    layout->addWidget(m_sectionHeader);
    layout->addWidget(m_scroll);
    layout->addWidget(m_leftovers);
    layout->addWidget(m_update);
    layout->addWidget(m_star);
    layout->addSpacing(2);
    layout->addWidget(m_footer);
    // the footer runs edge to edge
    layout->setAlignment(m_footer, Qt::AlignBottom);

    // another app in front; on a Mac, Qt keeps the panel the active window
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        if (state == Qt::ApplicationActive || windowType() == Qt::Popup || !isVisible())
            return;
        if (m_windowClosed.isValid() && m_windowClosed.elapsed() < 1000) {
            // the main window closed, and the app left the Dock with it: that
            // is not the person turning to another app. The keyboard comes
            // back, for Esc to go on closing it.
            m_windowClosed.invalidate();
            Platform::bringToFront(this);
            return;
        }
        leave();
    });
    qApp->installEventFilter(this);
    m_tick.setInterval(1s);
    connect(&m_tick, &QTimer::timeout, this, &QuickPanel::render);
    m_service->hide();
    m_primary->hide();
    m_leftovers->hide();
    Platform::prepareTrayPanel(this);
}

void QuickPanel::wire(ConnectionTile *tile)
{
    connect(tile, &ConnectionTile::connectRequested, this, &QuickPanel::connectRequested);
    connect(tile, &ConnectionTile::disconnectRequested, this, &QuickPanel::disconnectRequested);
    connect(tile, &ConnectionTile::codeRequested, this, [this](const QString &id) {
        hide();
        emit codeRequested(id);
    });
    connect(tile, &ConnectionTile::signInRequested, this, [this](const QString &id) {
        hide();
        emit signInRequested(id);
    });
    connect(tile, &ConnectionTile::opened, this, [this](const QString &key) {
        giveWay();
        emit openRequested(key);
    });
}

void QuickPanel::setState(const AppState &state)
{
    m_failed = false;
    m_state = state;
    render();
}

void QuickPanel::setFailed()
{
    m_failed = true;
    m_state.reset();
    render();
}

void QuickPanel::render()
{
    const qint64 at = now();
    if (!m_state) {
        m_summary->setTextIfChanged(m_failed ? tr("The state could not be read") : tr("Reading the state…"));
        m_service->hide();
        m_primary->hide();
        m_sectionHeader->hide();
        m_scroll->hide();
        m_leftovers->hide();
        fit();
        return;
    }
    const AppState &state = *m_state;
    m_summary->setTextIfChanged(Describe::summary(state));

    // the service
    const ServiceState &s = state.service;
    const bool missing = s.kind == ServiceState::Kind::NotRunning;
    const bool replaced = s.kind == ServiceState::Kind::Replaced;
    const bool outdated = s.kind == ServiceState::Kind::Outdated || s.kind == ServiceState::Kind::Unauthorized;
    m_service->setVisible(s.kind != ServiceState::Kind::Running);
    m_service->setToneFill(outdated || replaced ? Tone::Warning : Tone::Failed);
    m_serviceText->setTextIfChanged(Describe::service(s));
    m_serviceButton->setText(replaced ? tr("Open Again") : missing ? tr("Install…") : tr("Update…"));
    m_serviceButton->setTone(outdated || replaced ? Tone::Warning : Tone::Failed);
    m_serviceButton->setVisible(replaced || ((missing || outdated) && ServiceInstaller::isAvailable()));

    // the primary on top; then what waits for the user, then the rest
    const ConnectionRow *primary = nullptr;
    QList<ConnectionRow> rest;
    for (const ConnectionRow &r : state.profiles) {
        if (r.primary && !primary)
            primary = &r;
        else
            rest.append(r);
    }
    std::stable_sort(rest.begin(), rest.end(), [](const ConnectionRow &a, const ConnectionRow &b) {
        const auto rank = [](const ConnectionRow &r) { return Describe::tone(r) == Tone::Input ? 0 : 1; };
        return rank(a) < rank(b);
    });
    rest += state.unmatched;
    m_primary->setVisible(primary != nullptr);
    if (primary)
        m_primary->set(*primary, state, at);

    QStringList keys;
    for (const ConnectionRow &r : rest)
        keys.append(Describe::key(r));
    if (keys != m_keys) {
        m_keys = keys;
        // the layout owns them
        m_tiles.clear();
        Ui::clear(m_rows);
        for (qsizetype i = 0; i < rest.size(); ++i) {
            auto *tile = new ConnectionTile(false);
            wire(tile);
            m_rows->addWidget(tile);
            m_tiles.append(tile);
        }
        m_rows->addStretch(1);
    }
    for (qsizetype i = 0; i < rest.size(); ++i)
        m_tiles[i]->set(rest[i], state, at);
    m_sectionHeader->setVisible(!rest.isEmpty());
    m_sectionCount->setTextIfChanged(tr("%n profile(s)", nullptr, int(state.profiles.size())));
    m_scroll->setVisible(!rest.isEmpty());

    // what is left behind
    const auto items = HealthPage::itemsOf(state);
    const qsizetype serious = std::count_if(items.begin(), items.end(), [](const auto &i) {
        return i.first == Tone::Failed || i.first == Tone::Warning;
    });
    m_leftovers->setVisible(serious > 0);
    m_leftoversTitle->setTextIfChanged(tr("%n thing(s) to look at", nullptr, int(serious)));
    m_leftoversText->setTextIfChanged(serious == 1 ? std::find_if(items.begin(), items.end(), [](const auto &i) {
                                                         return i.first == Tone::Failed || i.first == Tone::Warning;
                                                     })->second
                                                   : tr("Leftovers of old tunnels, or something that could not be read."));
    if (state.profiles.isEmpty() && state.unmatched.isEmpty())
        m_summary->setTextIfChanged(tr("No profiles yet"));
    fit();
}

void QuickPanel::fit()
{
    // the rows scroll only when the screen is too short for them
    const QScreen *screen = QGuiApplication::screenAt(m_anchor.isValid() ? m_anchor.center() : QCursor::pos());
    if (!screen)
        screen = QGuiApplication::primaryScreen();
    const int room = screen ? int(screen->availableGeometry().height() * 0.8) : 700;
    const int width = Width - layout()->contentsMargins().left() - layout()->contentsMargins().right();
    const int rows = m_rows->hasHeightForWidth() ? m_rows->totalHeightForWidth(width) : m_rows->totalSizeHint().height();
    // the rest, without the rows
    m_scroll->setFixedHeight(0);
    layout()->invalidate();
    const int others = layout()->totalHeightForWidth(Width);
    m_scroll->setFixedHeight(m_scroll->isHidden() ? 0 : qMax(0, qMin(rows, room - others)));
    layout()->invalidate();
    resize(Width, layout()->totalHeightForWidth(Width));
}

void QuickPanel::popUp(const QRect &anchor)
{
    m_anchor = anchor;
    render();
    const QPoint pointer = QCursor::pos();
    QScreen *screen = QGuiApplication::screenAt(anchor.isValid() ? anchor.center() : pointer);
    if (!screen)
        screen = QGuiApplication::primaryScreen();
    const QRect room = screen->availableGeometry();
    const QPoint at = anchor.isValid() ? anchor.center() : pointer;
    const bool below = at.y() < room.center().y();
    int x = at.x() - width() / 2;
    int y = below ? (anchor.isValid() ? anchor.bottom() + 6 : at.y() + 10) : (anchor.isValid() ? anchor.top() : at.y()) - height() - 6;
    x = std::clamp(x, room.left() + 6, room.right() - width() - 6);
    y = std::clamp(y, room.top() + 4, qMax(room.top() + 4, room.bottom() - height() - 4));
    if (!Platform::placeByTray(this, at))
        move(x, y);
    Platform::bringToFront(this);
}

bool QuickPanel::reading() const
{
    if (!m_state)
        return false;
    // no text yet: the credentials, which 1Password or the keychain may ask
    // the user to approve in a window of theirs
    return std::any_of(m_state->profiles.cbegin(), m_state->profiles.cend(),
                       [](const ConnectionRow &r) { return r.pending && r.pendingText.isEmpty(); });
}

// The main window is opening: a popup would be in its way, and gone at the
// first click in it; the panel of a Mac floats beside it, and stays until
// its icon is clicked again, or another app is.
void QuickPanel::giveWay()
{
    if (windowType() == Qt::Popup)
        hide();
}

bool QuickPanel::eventFilter(QObject *watched, QEvent *event)
{
    if (event->type() == QEvent::Close && isVisible() && watched != this && watched->isWidgetType()
        && static_cast<QWidget *>(watched)->isWindow())
        m_windowClosed.start();
    return QWidget::eventFilter(watched, event);
}

void QuickPanel::leave()
{
    if (!reading())
        hide();
}

bool QuickPanel::justClosed() const
{
    return m_closed.isValid() && m_closed.elapsed() < 300;
}

void QuickPanel::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const Theme::Surfaces &s = Theme::surfaces(Theme::isDark(this));
    const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    QPainterPath shape;
    shape.addRoundedRect(r, Radius, Radius);
    p.fillPath(shape, s.window);
    p.save();
    p.setClipPath(shape);
    const QRect foot = m_footer->geometry().adjusted(-20, -1, 20, 20);
    p.fillRect(foot, s.sidebar);
    p.fillRect(QRect(foot.left(), foot.top(), foot.width(), 1), s.line);
    p.restore();
    p.setPen(QPen(s.line, 1));
    p.drawPath(shape);
}

QuickPanel::~QuickPanel()
{
    // gone while shown: QWidget hides it on the way out without this
    // class's hideEvent(), and a click in another app would reach it
    Platform::stopWatching(std::exchange(m_watch, nullptr));
}

void QuickPanel::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    m_tick.start();
    m_wasActive = false;
    if (!m_watch)
        // queued: hiding removes the monitor, not to be done from its own call
        m_watch = Platform::watchClicksElsewhere(
            [this] { QMetaObject::invokeMethod(this, &QuickPanel::leave, Qt::QueuedConnection); });
}

void QuickPanel::hideEvent(QHideEvent *event)
{
    QWidget::hideEvent(event);
    m_tick.stop();
    m_closed.start();
    Platform::stopWatching(std::exchange(m_watch, nullptr));
}

void QuickPanel::changeEvent(QEvent *event)
{
    QWidget::changeEvent(event);
    if (event->type() != QEvent::ActivationChange || windowType() == Qt::Popup)
        return;
    const bool active = isActiveWindow();
    if (active && !m_wasActive)
        // asked for before the app came forward, it got no keyboard
        activateWindow();
    else if (!active && m_wasActive && isVisible() && !QApplication::activeWindow()
             && !(m_windowClosed.isValid() && m_windowClosed.elapsed() < 1000))
        // another app in front: a popup would be gone. A window of this app
        // in front is the one the panel opened, or sits beside.
        leave();
    m_wasActive = active;
}

void QuickPanel::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Escape)
        hide();
    else
        QWidget::keyPressEvent(event);
}
