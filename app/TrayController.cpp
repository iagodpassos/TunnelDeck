#include "TrayController.h"

#include "PanelWindow.h"
#include "TrayIcon.h"

#include <utility>

TrayController::TrayController(QObject *parent)
    : QObject(parent)
{
    m_icon.setContextMenu(&m_menu);
    connect(&m_menu, &QMenu::aboutToShow, this, &TrayController::refreshRequested);
    // changing an open menu would move its items under the pointer
    connect(&m_menu, &QMenu::aboutToHide, this, [this] {
        if (m_stale)
            // after the chosen item, if any, has been triggered
            QMetaObject::invokeMethod(this, &TrayController::rebuild, Qt::QueuedConnection);
    });
    rebuild();
}

void TrayController::show()
{
    m_icon.show();
}

void TrayController::setState(const AppState &state)
{
    m_failed = false;
    update(state);
}

void TrayController::setFailed()
{
    m_failed = true;
    update(std::nullopt);
}

void TrayController::update(std::optional<AppState> state)
{
    m_state = std::move(state);

    auto kind = TrayIcon::Kind::Idle;
    int others = 0;
    if (!m_state || m_state->needsAttention()) {
        kind = TrayIcon::Kind::Attention;
    } else {
        others = m_state->othersConnected();
        if (others > 0 || m_state->primaryConnected())
            kind = TrayIcon::Kind::Connected;
    }
    m_icon.setIcon(TrayIcon::make(kind, others));
    changed();
}

void TrayController::setSignInAvailable(bool available)
{
    m_signInAvailable = available;
    changed();
}

void TrayController::setSignInBusy(bool busy)
{
    m_signInBusy = busy;
    changed();
}

void TrayController::changed()
{
    if (m_menu.isVisible())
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
        addSignIns();
        if (const auto n = m_state->leftovers.size() + m_state->problems.size(); n > 0) {
            m_menu.addSeparator();
            connect(m_menu.addAction(tr("Warnings: %1").arg(n)), &QAction::triggered, this,
                    &TrayController::panelRequested);
        }
    }

    m_menu.addSeparator();
    connect(m_menu.addAction(tr("Open TunnelDeck")), &QAction::triggered, this,
            &TrayController::panelRequested);
    connect(m_menu.addAction(tr("Quit")), &QAction::triggered, this, &TrayController::quitRequested);
}

void TrayController::addSignIns()
{
    if (!m_signInAvailable)
        return;
    bool first = true;
    for (const ConnectionRow &row : std::as_const(m_state->profiles)) {
        if (row.kind != u"cisco")
            continue;
        if (std::exchange(first, false))
            m_menu.addSeparator();
        // until TunnelDeck connects by itself, the login alone can be tried:
        // the session it saves is for openconnect
        QString text = tr("Sign In to %1 and Save the Session…").arg(PanelWindow::displayName(row));
        text.replace(u'&', QStringLiteral("&&"));
        QAction *action = m_menu.addAction(text);
        action->setEnabled(!m_signInBusy);
        connect(action, &QAction::triggered, this, [this, id = row.id] { emit signInRequested(id); });
    }
}

void TrayController::addConnection(const ConnectionRow &row)
{
    QString text = PanelWindow::displayName(row);
    if (!row.iface.isEmpty())
        text = tr("%1 (%2)", "connection (interface)").arg(text, row.iface);
    // a single & would underline the next letter
    text.replace(u'&', QStringLiteral("&&"));

    // connecting comes with the OpenVPN driver; until then this only shows
    // what is up
    QAction *action = m_menu.addAction(text);
    action->setCheckable(true);
    action->setChecked(row.external);
    action->setEnabled(false);
}
