#include "TrayController.h"

#include "Describe.h"
#include "Preferences.h"
#include "ui/Widgets.h"
#ifdef Q_OS_LINUX
#include "linux/StatusNotifier.h"
#endif

#include <QEvent>
#include <QGuiApplication>
#include <QPainter>

#include <utility>

using namespace std::chrono_literals;

namespace {

// A connection's avatar, for its menu item.
QIcon avatarIcon(const ConnectionRow &row, const AppState &state)
{
    QIcon icon;
    for (const int scale : {1, 2}) {
        QPixmap pm(16 * scale, 16 * scale);
        pm.setDevicePixelRatio(scale);
        pm.fill(Qt::transparent);
        QPainter p(&pm);
        Ui::paintAvatar(p, QRectF(0, 0, 16, 16), Describe::initials(row, state), Describe::key(row),
                        row.id.isEmpty(), Theme::isDark(nullptr));
        p.end();
        icon.addPixmap(pm);
    }
    return icon;
}

} // namespace

bool TrayController::isAvailable()
{
#ifdef Q_OS_LINUX
    if (StatusNotifier::isAvailable())
        return true;
#endif
    return QSystemTrayIcon::isSystemTrayAvailable();
}

TrayController::TrayController(QObject *parent)
    : QObject(parent)
{
#if defined(Q_OS_MACOS)
    // with a menu set, macOS would open it on any click; both clicks open
    // the window or the quick panel there
#else
#ifdef Q_OS_LINUX
    // as on a Mac: the tray tells of both clicks, and where they were
    if (StatusNotifier::isAvailable()) {
        m_item = new StatusNotifier(this);
        connect(m_item, &StatusNotifier::clicked, this, [this](QPoint at) {
            m_clickedAt = at;
            click(false);
        });
        connect(m_item, &StatusNotifier::rightClicked, this, [this](QPoint at) {
            m_clickedAt = at;
            click(true);
        });
    }
#endif
    // a tray of old: the system's menu has the right button
    if (!m_item)
        m_icon.setContextMenu(&m_menu);
#endif
    connect(&m_icon, &QSystemTrayIcon::activated, this, &TrayController::activated);
    connect(&m_menu, &QMenu::aboutToShow, this, [this] {
        m_menuOpen = true;
        emit refreshRequested();
    });
    connect(&m_menu, &QMenu::aboutToHide, this, &TrayController::menuClosed);

    connect(&m_panel, &QuickPanel::connectRequested, this, &TrayController::connectRequested);
    connect(&m_panel, &QuickPanel::disconnectRequested, this, &TrayController::disconnectRequested);
    connect(&m_panel, &QuickPanel::codeRequested, this, &TrayController::codeRequested);
    connect(&m_panel, &QuickPanel::signInRequested, this, &TrayController::signInRequested);
    connect(&m_panel, &QuickPanel::openRequested, this, [this](const QString &key) {
        if (key.isEmpty())
            emit panelRequested();
        else
            emit connectionRequested(key);
    });
    connect(&m_panel, &QuickPanel::healthRequested, this, &TrayController::healthRequested);
    connect(&m_panel, &QuickPanel::installRequested, this, &TrayController::installRequested);
    connect(&m_panel, &QuickPanel::quitRequested, this, &TrayController::quitRequested);
    connect(&m_panel, &QuickPanel::settingsRequested, this, &TrayController::settingsRequested);

    connect(&m_icon, &QSystemTrayIcon::messageClicked, this, &TrayController::messageClicked);
    connect(&m_frames, &QTimer::timeout, this, &TrayController::animate);
    setIcon(TrayIcon::make(TrayIcon::Kind::Idle));
    m_icon.setToolTip(QStringLiteral("TunnelDeck"));
#ifndef Q_OS_MACOS
    qApp->installEventFilter(this);
#endif
    rebuild();
}

bool TrayController::eventFilter(QObject *watched, QEvent *event)
{
    if (watched == qApp && event->type() == QEvent::ApplicationPaletteChange)
        setIcon(TrayIcon::make(m_kind, m_count, m_frame));
    return QObject::eventFilter(watched, event);
}

void TrayController::show()
{
#ifdef Q_OS_LINUX
    if (m_item) {
        m_item->show();
        return;
    }
#endif
    m_icon.show();
}

void TrayController::setIcon(const QIcon &icon)
{
#ifdef Q_OS_LINUX
    if (m_item) {
        m_item->setIcon(icon);
        return;
    }
#endif
    m_icon.setIcon(icon);
}

QRect TrayController::anchor() const
{
    if (m_item)
        return QRect(m_clickedAt, QSize(1, 1));
    return m_icon.geometry();
}

void TrayController::showMessage(const QString &title, const QString &body)
{
    if (m_icon.isVisible())
        m_icon.showMessage(title, body, QSystemTrayIcon::Information, 8000);
}

void TrayController::setState(const AppState &state)
{
    m_failed = false;
    m_panel.setState(state);
    update(state);
}

void TrayController::setFailed()
{
    m_failed = true;
    m_panel.setFailed();
    update(std::nullopt);
}

TrayIcon::Kind TrayController::kindOf(const std::optional<AppState> &state)
{
    using K = TrayIcon::Kind;
    if (!state)
        return K::Attention;
    if (state->waitingForUser() > 0)
        return K::Input;
    // what is under way is what the user is following; a failure shows
    // again once it is done
    if (state->anyBusy())
        return K::Busy;
    if (state->needsAttention())
        return K::Attention;
    return state->connectedCount() > 0 ? K::Connected : K::Idle;
}

void TrayController::update(std::optional<AppState> state)
{
    m_state = std::move(state);
    const TrayIcon::Kind kind = kindOf(m_state);
    const int count = m_state ? m_state->connectedCount() : 0;
    if (kind != m_kind || count != m_count) {
        m_kind = kind;
        m_count = count;
        m_frame = 0;
        setIcon(TrayIcon::make(kind, count));
        const int frames = TrayIcon::frames(kind);
        if (frames > 1)
            m_frames.start(kind == TrayIcon::Kind::Busy ? 140ms : 700ms);
        else
            m_frames.stop();
    }
    const QString summary = m_state ? Describe::summary(*m_state) : QString();
#ifdef Q_OS_LINUX
    if (m_item) {
        m_item->setToolTip(QStringLiteral("TunnelDeck"), summary);
        // what waits for the user shows even among the hidden icons
        m_item->setNeedsAttention(kind == TrayIcon::Kind::Input);
    }
#endif
    m_icon.setToolTip(summary.isEmpty() ? QStringLiteral("TunnelDeck") : QStringLiteral("TunnelDeck: ") + summary);
    changed();
}

void TrayController::animate()
{
    m_frame = (m_frame + 1) % TrayIcon::frames(m_kind);
    setIcon(TrayIcon::make(m_kind, m_count, m_frame));
}

void TrayController::activated(QSystemTrayIcon::ActivationReason reason)
{
    switch (reason) {
    case QSystemTrayIcon::Trigger:
        // a control-click is a right click on a Mac
        click(QGuiApplication::queryKeyboardModifiers() & Qt::MetaModifier);
        break;
    case QSystemTrayIcon::Context:
        // elsewhere the system opens the menu
#ifdef Q_OS_MACOS
        click(true);
#endif
        break;
    case QSystemTrayIcon::DoubleClick:
        m_panel.hide();
        emit panelRequested();
        break;
    default:
        break;
    }
}

void TrayController::click(bool right)
{
    if (Preferences::onClick(right) == Preferences::Click::Panel) {
        togglePanel();
        return;
    }
    m_panel.hide();
    emit panelRequested();
}

void TrayController::menuClosed()
{
    if (!std::exchange(m_menuOpen, false))
        return;
    if (m_stale)
        // after the chosen item, if any, has been triggered
        QMetaObject::invokeMethod(this, &TrayController::rebuild, Qt::QueuedConnection);
}

void TrayController::togglePanel()
{
    if (m_panel.isVisible()) {
        m_panel.hide();
        return;
    }
    // the click that closed it, by landing outside it
    if (m_panel.justClosed())
        return;
    emit refreshRequested();
    m_panel.popUp(anchor());
}

void TrayController::changed()
{
    // changing an open menu would move its items under the pointer
    if (m_menuOpen || m_menu.isVisible())
        m_stale = true;
    else
        rebuild();
}

void TrayController::rebuild()
{
    m_stale = false;
    m_menu.clear();

    const auto note = [this](const QString &text) { m_menu.addAction(text)->setEnabled(false); };
    if (m_failed)
        note(tr("The state could not be read"));
    else if (!m_state)
        note(tr("Reading the state…"));

    if (m_state) {
        bool primaryShown = false;
        for (const ConnectionRow &row : std::as_const(m_state->profiles)) {
            if (primaryShown && !row.primary) {
                m_menu.addSeparator();
                primaryShown = false;
            }
            addConnection(row);
            primaryShown = row.primary;
        }
        if (m_state->profiles.isEmpty())
            note(tr("No profiles yet"));
        if (!m_state->unmatched.isEmpty()) {
            m_menu.addSeparator();
            for (const ConnectionRow &row : std::as_const(m_state->unmatched))
                addConnection(row);
        }
        if (const auto n = m_state->leftovers.size() + m_state->problems.size(); n > 0) {
            m_menu.addSeparator();
            connect(m_menu.addAction(tr("Warnings: %1").arg(n)), &QAction::triggered, this,
                    &TrayController::healthRequested);
        }
    }

    m_menu.addSeparator();
    connect(m_menu.addAction(tr("Open TunnelDeck")), &QAction::triggered, this,
            &TrayController::panelRequested);
    connect(m_menu.addAction(tr("Settings…")), &QAction::triggered, this, &TrayController::settingsRequested);
    connect(m_menu.addAction(tr("Quit")), &QAction::triggered, this, &TrayController::quitRequested);
}

void TrayController::addConnection(const ConnectionRow &row)
{
    QString text = Describe::name(row);
    if ((row.managed && !row.connected()) || row.pending) {
        // where it stands, when it is not simply up
        // the reason is in the window: too long for a menu
        QString state = Describe::status(row);
        if (row.failed() && !row.pending)
            state = row.expired() ? tr("Expired") : tr("Failed");
        text = tr("%1 · %2", "connection · state").arg(text, state);
    } else if (!row.iface.isEmpty()) {
        text = tr("%1 (%2)", "connection (interface)").arg(text, row.iface);
    }
    // a single & would underline the next letter
    text.replace(u'&', QStringLiteral("&&"));

    QAction *action = m_menu.addAction(text);
    action->setIcon(avatarIcon(row, *m_state));
    action->setCheckable(true);
    action->setChecked(row.connected());
    // what others connected is only shown; a failed connection is tried again
    const bool disconnects = row.managed && !row.failed();
    // a sign-in under way, out of sight: its window, should the user want it
    const bool signIn = row.pending && row.kind == u"cisco" && !row.pendingText.isEmpty();
    action->setEnabled(signIn || (!row.pending && (disconnects || row.connectable())));
    connect(action, &QAction::triggered, this, [this, id = row.id, disconnects, signIn, code = row.needsCode()] {
        // the check mark must keep telling the truth
        if (signIn)
            emit signInRequested(id);
        else if (code)
            emit codeRequested(id);
        else if (disconnects)
            emit disconnectRequested(id);
        else
            emit connectRequested(id);
    });
}
