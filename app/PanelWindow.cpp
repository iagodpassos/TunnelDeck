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

namespace {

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
    m_connections->setSelectionMode(QAbstractItemView::NoSelection);
    m_connections->header()->setSectionResizeMode(QHeaderView::ResizeToContents);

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
    layout->addWidget(m_warningsTitle);
    layout->addWidget(m_warnings);

    m_warningsTitle->hide();
    m_warnings->hide();
}

void PanelWindow::present()
{
    setWindowState(windowState() & ~Qt::WindowMinimized);
    show();
    raise();
    activateWindow();
    Platform::activate();
}

QString PanelWindow::displayName(const ConnectionRow &row)
{
    // without a name, all that is known is its type
    return row.name.isEmpty() ? tr("Other %1").arg(row.stack) : row.name;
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

    m_connections->clear();
    for (const auto &row : state.profiles + state.unmatched) {
        QString status = tr("Disconnected");
        if (row.external)
            status = row.iface.isEmpty() ? tr("Connected outside TunnelDeck")
                                         : tr("Connected outside TunnelDeck (%1)").arg(row.iface);
        auto *item = new QTreeWidgetItem(m_connections, {displayName(row), row.stack, status});
        if (row.primary) {
            QFont font = item->font(0);
            font.setBold(true);
            item->setFont(0, font);
        }
    }

    m_warnings->clear();
    const QIcon serious = style()->standardIcon(QStyle::SP_MessageBoxWarning);
    const QIcon minor = style()->standardIcon(QStyle::SP_MessageBoxInformation);
    for (const QString &problem : state.problems)
        new QListWidgetItem(serious, problem, m_warnings);
    for (const Leftover &l : state.leftovers)
        new QListWidgetItem(l.blocking ? serious : minor, l.text, m_warnings);
    const bool any = m_warnings->count() > 0;
    m_warningsTitle->setVisible(any);
    m_warnings->setVisible(any);
}

void PanelWindow::installFinished(const QString &error)
{
    m_install->setEnabled(true);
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
    m_warnings->clear();
    m_warningsTitle->hide();
    m_warnings->hide();
    m_install->hide();
    m_service->setText(tr("The state could not be read"));
}
