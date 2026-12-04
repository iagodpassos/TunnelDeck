#include "PanelWindow.h"

#include "Platform.h"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QStyle>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace Qt::StringLiterals;

namespace {

// what tells the rows of the list apart: the profile, or for a connection
// made outside TunnelDeck, its name and type
constexpr int KeyRole = Qt::UserRole + 1;

QString rowKey(const ConnectionRow &row)
{
    const QString who = row.id.isEmpty() ? u"\x1f"_s + row.name + u'\x1f' + row.stack : row.id;
    // the primary one is in bold
    return row.primary ? u'*' + who : who;
}

void setText(QTreeWidgetItem *item, int column, const QString &text)
{
    if (item->text(column) != text)
        item->setText(column, text);
}

QString serviceText(const ServiceState &s)
{
    switch (s.kind) {
    case ServiceState::Kind::Running:
        return s.dev ? PanelWindow::tr("Service running (%1, development)").arg(s.version)
                     : PanelWindow::tr("Service running (%1)").arg(s.version);
    case ServiceState::Kind::NotRunning:
        return PanelWindow::tr("The service is not installed or not running");
    case ServiceState::Kind::Outdated:
        return PanelWindow::tr("The installed service (%1) needs to be updated").arg(s.version);
    case ServiceState::Kind::Unauthorized:
        return PanelWindow::tr("This copy of TunnelDeck is not registered with the service (%1)")
            .arg(s.version);
    case ServiceState::Kind::Failed:
        break;
    }
    return PanelWindow::tr("The service could not be reached: %1").arg(s.reason);
}

} // namespace

PanelWindow::PanelWindow(QWidget *parent)
    : QWidget(parent)
{
    setWindowTitle(QStringLiteral("TunnelDeck"));
    resize(560, 460);

    m_service = new QLabel(tr("Reading the state…"));
    // error messages come from outside: never interpret them as HTML
    m_service->setTextFormat(Qt::PlainText);
    m_service->setWordWrap(true);
    m_install = new QPushButton;
    m_install->hide();
    connect(m_install, &QPushButton::clicked, this, [this] {
        m_install->setEnabled(false);
        m_installer.install();
    });
    connect(&m_installer, &ServiceInstaller::finished, this, &PanelWindow::installFinished);
    auto *refresh = new QPushButton(tr("Refresh"));
    connect(refresh, &QPushButton::clicked, this, &PanelWindow::refreshRequested);

    m_connections = new QTreeWidget;
    m_connections->setHeaderLabels({tr("Connection"), tr("Type"), tr("State")});
    m_connections->setRootIsDecorated(false);
    m_connections->setUniformRowHeights(true);
    m_connections->setSelectionMode(QAbstractItemView::SingleSelection);
    m_connections->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    connect(m_connections, &QTreeWidget::itemSelectionChanged, this, &PanelWindow::selectionChanged);
    connect(m_connections, &QTreeWidget::itemActivated, this, [this] {
        if (const ConnectionRow *row = selected())
            toggle(*row);
    });

    m_connect = new QPushButton(tr("Connect"));
    m_disconnect = new QPushButton(tr("Disconnect"));
    connect(m_connect, &QPushButton::clicked, this, [this] {
        if (const ConnectionRow *row = selected())
            emit connectRequested(row->id);
    });
    connect(m_disconnect, &QPushButton::clicked, this, [this] {
        if (const ConnectionRow *row = selected())
            emit disconnectRequested(row->id);
    });
    auto *actions = new QHBoxLayout;
    actions->addStretch(1);
    actions->addWidget(m_connect);
    actions->addWidget(m_disconnect);

    m_warningsTitle = new QLabel(tr("Warnings"));
    m_warnings = new QListWidget;
    m_warnings->setWordWrap(true);
    m_warnings->setMaximumHeight(120);

    auto *top = new QHBoxLayout;
    top->addWidget(m_service, 1);
    top->addWidget(m_install);
    top->addWidget(refresh);
    auto *layout = new QVBoxLayout(this);
    layout->addLayout(top);
    layout->addWidget(m_connections, 1);
    layout->addLayout(actions);
    layout->addWidget(m_warningsTitle);
    layout->addWidget(m_warnings);

    m_warningsTitle->hide();
    m_warnings->hide();
    selectionChanged();
}

void PanelWindow::present()
{
    Platform::bringToFront(this);
}

QString PanelWindow::displayName(const ConnectionRow &row)
{
    // without a name, all that is known is its type
    return row.name.isEmpty() ? tr("Other %1").arg(row.stack) : row.name;
}

QString PanelWindow::statusText(const ConnectionRow &row)
{
    if (row.pending)
        return row.pendingText.isEmpty() ? tr("Reading the credentials…") : row.pendingText;
    if (row.external)
        return row.iface.isEmpty() ? tr("Connected outside TunnelDeck")
                                   : tr("Connected outside TunnelDeck (%1)").arg(row.iface);
    if (!row.managed)
        return tr("Disconnected");
    if (row.session == u"connected") {
        if (row.discovery)
            return tr("Connected (%1), discovering: nothing applied").arg(row.iface);
        return tr("Connected (%1), %n route(s)", nullptr, row.routes).arg(row.iface);
    }
    if (row.session == u"starting")
        return tr("Starting…");
    if (row.session == u"connecting") {
        // openvpn's step: AUTH, GET_CONFIG...
        QString step = row.detail.toLower();
        step.replace(u'_', u' ');
        return step.isEmpty() ? tr("Connecting…") : tr("Connecting (%1)…").arg(step);
    }
    if (row.session == u"reconnecting")
        return tr("Reconnecting (%1)…").arg(row.detail);
    if (row.needsCode())
        return tr("Waiting for the one-time code…");
    if (row.session == u"disconnecting")
        return tr("Disconnecting…");
    if (row.expired())
        return tr("Expired: %1").arg(row.detail);
    if (row.failed())
        return tr("Failed: %1").arg(row.detail);
    return row.session;
}

const ConnectionRow *PanelWindow::selected() const
{
    const QList<QTreeWidgetItem *> items = m_connections->selectedItems();
    if (items.isEmpty())
        return nullptr;
    const QString id = items.first()->data(0, Qt::UserRole).toString();
    for (const ConnectionRow &row : m_rows) {
        if (!id.isEmpty() && row.id == id)
            return &row;
    }
    return nullptr;
}

void PanelWindow::selectionChanged()
{
    const ConnectionRow *row = selected();
    m_connect->setEnabled(row && row->connectable());
    m_disconnect->setEnabled(row && row->managed && !row->pending);
    // a failed or expired connection is only there to be read
    m_disconnect->setText(row && row->failed() ? tr("Dismiss") : tr("Disconnect"));
}

void PanelWindow::toggle(const ConnectionRow &row)
{
    if (row.managed && !row.failed() && !row.pending)
        emit disconnectRequested(row.id);
    else if (row.connectable())
        emit connectRequested(row.id);
}

void PanelWindow::setState(const AppState &state)
{
    m_service->setText(serviceText(state.service));
    const auto kind = state.service.kind;
    const bool missing = kind == ServiceState::Kind::NotRunning;
    const bool mismatched =
        kind == ServiceState::Kind::Outdated || kind == ServiceState::Kind::Unauthorized;
    m_install->setText(missing ? tr("Install…") : tr("Update…"));
    m_install->setVisible((missing || mismatched) && ServiceInstaller::isAvailable());

    fillConnections(state);
    fillWarnings(state);
}

// The state is read again every second while something connects. Rebuilding
// the list each time would throw away what Qt's bridge to the accessibility
// of macOS knows of its cells, and fill the log with its complaints while an
// assistive app reads the window: when the connections are the same, only
// what is said of them changes.
void PanelWindow::fillConnections(const AppState &state)
{
    const QList<ConnectionRow> rows = state.profiles + state.unmatched;
    m_rows = state.profiles;
    bool same = m_connections->topLevelItemCount() == rows.size();
    for (qsizetype i = 0; same && i < rows.size(); ++i)
        same = m_connections->topLevelItem(int(i))->data(0, KeyRole).toString() == rowKey(rows[i]);
    if (!same) {
        // the selection is kept by id
        const QList<QTreeWidgetItem *> chosen = m_connections->selectedItems();
        const QString keep = chosen.isEmpty() ? QString() : chosen.first()->data(0, Qt::UserRole).toString();
        m_connections->clear();
        for (const ConnectionRow &row : rows) {
            auto *item = new QTreeWidgetItem(m_connections);
            item->setData(0, Qt::UserRole, row.id);
            item->setData(0, KeyRole, rowKey(row));
            if (row.primary) {
                QFont font = item->font(0);
                font.setBold(true);
                item->setFont(0, font);
            }
            if (!keep.isEmpty() && row.id == keep)
                item->setSelected(true);
        }
    }
    for (qsizetype i = 0; i < rows.size(); ++i) {
        QTreeWidgetItem *item = m_connections->topLevelItem(int(i));
        const ConnectionRow &row = rows[i];
        const QString status = statusText(row);
        setText(item, 0, displayName(row));
        setText(item, 1, row.stack);
        setText(item, 2, status);
        // a failure's reason can be long
        if (item->toolTip(2) != status)
            item->setToolTip(2, status);
    }
    selectionChanged();
}

void PanelWindow::fillWarnings(const AppState &state)
{
    QList<std::pair<bool, QString>> shown;
    for (const QString &problem : state.problems)
        shown.append({true, problem});
    for (const Leftover &l : state.leftovers)
        shown.append({l.blocking, l.text});
    for (const ConnectionRow &row : state.profiles) {
        for (const QString &w : row.warnings)
            shown.append({false, tr("%1: %2", "connection: warning").arg(row.name, w)});
    }
    if (shown == m_warningsShown)
        return;
    m_warningsShown = shown;
    m_warnings->clear();
    const QIcon serious = style()->standardIcon(QStyle::SP_MessageBoxWarning);
    const QIcon minor = style()->standardIcon(QStyle::SP_MessageBoxInformation);
    for (const auto &[grave, text] : std::as_const(shown))
        new QListWidgetItem(grave ? serious : minor, text, m_warnings);
    const bool any = !shown.isEmpty();
    m_warningsTitle->setVisible(any);
    m_warnings->setVisible(any);
}

void PanelWindow::installFinished(const QString &error)
{
    m_install->setEnabled(true);
    // back from macOS's password dialog
    if (isVisible())
        Platform::bringToFront(this);
    if (!error.isEmpty()) {
        auto *box = new QMessageBox(QMessageBox::Warning, windowTitle(),
                                    tr("The service could not be installed."), QMessageBox::Ok, this);
        box->setAttribute(Qt::WA_DeleteOnClose);
        box->setInformativeText(error);
        box->setTextFormat(Qt::PlainText);
        box->open();
    }
    emit refreshRequested();
}

void PanelWindow::setFailed()
{
    // what was shown before may no longer be true
    m_connections->clear();
    m_rows.clear();
    selectionChanged();
    m_warnings->clear();
    m_warningsShown.clear();
    m_warningsTitle->hide();
    m_warnings->hide();
    m_install->hide();
    m_service->setText(tr("The state could not be read"));
}
