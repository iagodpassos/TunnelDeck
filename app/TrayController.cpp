#include "TrayController.h"

#include "Describe.h"
#include "Platform.h"
#include "ui/Widgets.h"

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

TrayController::TrayController(QObject *parent)
    : QObject(parent)
{
#ifdef Q_OS_MACOS
    // with a menu set, macOS would open it on any click
#else
    m_icon.setContextMenu(&m_menu);
#endif
    connect(&m_icon, &QSystemTrayIcon::activated, this, &TrayController::activated);
    connect(&m_menu, &QMenu::aboutToShow, this, &TrayController::refreshRequested);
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

    connect(&m_icon, &QSystemTrayIcon::messageClicked, this, &TrayController::messageClicked);
    connect(&m_frames, &QTimer::timeout, this, &TrayController::animate);
    m_release.setInterval(10ms);
    connect(&m_release, &QTimer::timeout, this, &TrayController::released);
    m_icon.setIcon(TrayIcon::make(TrayIcon::Kind::Idle));
    m_icon.setToolTip(QStringLiteral("TunnelDeck"));
    rebuild();
}

void TrayController::show()
{
    m_icon.show();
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
    if (state->needsAttention())
        return K::Attention;
    if (state->anyBusy())
        return K::Busy;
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
        m_icon.setIcon(TrayIcon::make(kind, count));
        const int frames = TrayIcon::frames(kind);
        if (frames > 1)
            m_frames.start(kind == TrayIcon::Kind::Busy ? 140ms : 700ms);
        else
            m_frames.stop();
    }
    m_icon.setToolTip(m_state ? QStringLiteral("TunnelDeck: ") + Describe::summary(*m_state) : QStringLiteral("TunnelDeck"));
    changed();
}

void TrayController::animate()
{
    m_frame = (m_frame + 1) % TrayIcon::frames(m_kind);
    m_icon.setIcon(TrayIcon::make(m_kind, m_count, m_frame));
}

void TrayController::activated(QSystemTrayIcon::ActivationReason reason)
{
    switch (reason) {
    case QSystemTrayIcon::Trigger:
        // a control-click is a right click on a Mac
        if (QGuiApplication::queryKeyboardModifiers() & Qt::MetaModifier)
            menuWhenReleased();
        else
            togglePanel();
        break;
    case QSystemTrayIcon::Context:
#ifdef Q_OS_MACOS
        menuWhenReleased();
#endif
        break;
    case QSystemTrayIcon::DoubleClick:
        m_release.stop();
        m_panel.hide();
        emit panelRequested();
        break;
    default:
        break;
    }
}

void TrayController::menuWhenReleased()
{
    // A Mac reports the click as the button goes down, from within the icon's
    // own handling of it: the menu waits for that to be over.
    m_held.start();
    m_release.start();
}

void TrayController::released()
{
    if (Platform::mouseButtonsDown() && m_held.elapsed() < 2000)
        return;
    m_release.stop();
    showMenu();
}

void TrayController::showMenu()
{
    m_panel.hide();
    m_menuOpen = true;
    Platform::popUpMenu(&m_menu, m_icon.geometry());
#ifdef Q_OS_MACOS
    // the system's menu is back only once it closed
    menuClosed();
#endif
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
    m_panel.popUp(m_icon.geometry());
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
