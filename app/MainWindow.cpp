#include "MainWindow.h"

#include "ConnectionList.h"
#include "ConnectionPage.h"
#include "Describe.h"
#include "HealthPage.h"
#include "Platform.h"
#include "ui/Widgets.h"

#include <QDateTime>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QMessageBox>
#include <QPainter>
#include <QStackedWidget>
#include <QVBoxLayout>

using namespace std::chrono_literals;
using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

// The side of the window, a shade apart from the rest.
class Side : public QWidget
{
public:
    using QWidget::QWidget;

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        const Theme::Surfaces &s = Theme::surfaces(Theme::isDark(this));
        p.fillRect(rect(), s.sidebar);
        p.fillRect(QRect(width() - 1, 0, 1, height()), s.line);
    }
};

// The rest of the window.
class Surface : public QWidget
{
public:
    using QWidget::QWidget;

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.fillRect(rect(), Theme::surfaces(Theme::isDark(this)).window);
    }
};

qint64 now()
{
    return QDateTime::currentSecsSinceEpoch();
}

} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QWidget(parent)
{
    setWindowTitle(u"TunnelDeck"_s);
    resize(1000, 660);
    setMinimumSize(820, 560);

    // ---- the side
    auto *side = new Side;
    side->setFixedWidth(272);
    auto *searchBox = new Ui::Card;
    searchBox->setSurface(true);
    searchBox->setRadius(8);
    m_search = new QLineEdit;
    m_search->setFrame(false);
    m_search->setPlaceholderText(tr("Search connections"));
    m_search->setClearButtonEnabled(true);
    m_search->setAttribute(Qt::WA_MacShowFocusRect, false);
    QPalette clear = m_search->palette();
    clear.setColor(QPalette::Base, Qt::transparent);
    m_search->setPalette(clear);
    auto *lens = new QLabel;
    lens->setPixmap(Icons::pixmap(Icons::Name::Search, QColor(0x8e8e93), 14, 2.0));
    auto *searchLayout = new QHBoxLayout(searchBox);
    searchLayout->setContentsMargins(9, 3, 6, 3);
    searchLayout->setSpacing(6);
    searchLayout->addWidget(lens);
    searchLayout->addWidget(m_search, 1);

    m_list = new ConnectionList;
    connect(m_search, &QLineEdit::textChanged, m_list, &ConnectionList::filter);
    connect(m_list, &ConnectionList::chosen, this, [this] { showChosen(); });

    m_serviceRow = new Ui::Card;
    m_serviceRow->setRadius(9);
    m_serviceRow->setClickable(true);
    m_serviceDot = new Ui::Dot;
    m_serviceText = new Ui::Text({}, 0.92);
    m_serviceButton = new Ui::Button({}, Ui::Button::Kind::Tinted);
    m_serviceButton->hide();
    connect(m_serviceButton, &QPushButton::clicked, this, &MainWindow::installService);
    connect(m_serviceRow, &Ui::Card::clicked, this, &MainWindow::showHealth);
    auto *serviceLayout = new QHBoxLayout(m_serviceRow);
    serviceLayout->setContentsMargins(10, 6, 6, 6);
    serviceLayout->setSpacing(8);
    serviceLayout->addWidget(m_serviceDot);
    serviceLayout->addWidget(m_serviceText, 1);
    serviceLayout->addWidget(m_serviceButton);

    m_healthRow = new Ui::Card;
    m_healthRow->setRadius(9);
    m_healthRow->setClickable(true);
    m_healthDot = new Ui::Dot;
    m_healthText = new Ui::Text({}, 0.92);
    connect(m_healthRow, &Ui::Card::clicked, this, &MainWindow::showHealth);
    auto *healthLayout = new QHBoxLayout(m_healthRow);
    healthLayout->setContentsMargins(10, 8, 10, 8);
    healthLayout->setSpacing(8);
    healthLayout->addWidget(m_healthDot);
    healthLayout->addWidget(m_healthText, 1);
    healthLayout->addWidget(new Ui::Text(u"›"_s, 1.1, QFont::Normal, Ui::Text::Ink::Faint));

    auto *sideLayout = new QVBoxLayout(side);
    sideLayout->setContentsMargins(0, 14, 0, 10);
    sideLayout->setSpacing(6);
    auto *searchRow = new QHBoxLayout;
    searchRow->setContentsMargins(12, 0, 12, 4);
    searchRow->addWidget(searchBox);
    sideLayout->addLayout(searchRow);
    sideLayout->addWidget(m_list, 1);
    auto *foot = new QVBoxLayout;
    foot->setContentsMargins(10, 6, 10, 0);
    foot->setSpacing(6);
    foot->addWidget(m_serviceRow);
    foot->addWidget(m_healthRow);
    sideLayout->addLayout(foot);

    // ---- the rest
    auto *main = new Surface;
    auto *refresh = new Ui::IconButton(Icons::Name::Refresh, tr("Refresh"));
    connect(refresh, &QAbstractButton::clicked, this, &MainWindow::refreshRequested);
    auto *bar = new QHBoxLayout;
    bar->setContentsMargins(22, 10, 14, 6);
    bar->addStretch(1);
    bar->addWidget(refresh);

    m_page = new ConnectionPage;
    connect(m_page, &ConnectionPage::connectRequested, this, &MainWindow::connectRequested);
    connect(m_page, &ConnectionPage::disconnectRequested, this, &MainWindow::disconnectRequested);
    connect(m_page, &ConnectionPage::codeRequested, this, &MainWindow::codeRequested);
    connect(m_page, &ConnectionPage::signInRequested, this, &MainWindow::signInRequested);
    m_health = new HealthPage;
    m_health->setInstallable(ServiceInstaller::isAvailable(), false);
    connect(m_health, &HealthPage::installRequested, this, &MainWindow::installService);
    connect(&m_installer, &ServiceInstaller::finished, this, &MainWindow::installFinished);
    m_empty = new Ui::Text(tr("Reading the state…"), 1.1, QFont::Normal, Ui::Text::Ink::Secondary);
    m_empty->setAlignment(Qt::AlignCenter);
    m_empty->setWordWrap(true);

    m_stack = new QStackedWidget;
    m_stack->addWidget(m_empty);
    m_stack->addWidget(m_page);
    m_stack->addWidget(m_health);
    auto *mainLayout = new QVBoxLayout(main);
    mainLayout->setContentsMargins(0, 0, 0, 0);
    mainLayout->setSpacing(0);
    mainLayout->addLayout(bar);
    mainLayout->addWidget(m_stack, 1);

    auto *layout = new QHBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    layout->addWidget(side);
    layout->addWidget(main, 1);

    // the times shown move on
    m_tick.setInterval(1s);
    connect(&m_tick, &QTimer::timeout, this, &MainWindow::render);
}

void MainWindow::present()
{
    Platform::bringToFront(this);
}

bool MainWindow::showsHealth() const
{
    return m_stack->currentWidget() == m_health;
}

void MainWindow::showConnection(const QString &key)
{
    if (m_list->select(key))
        showChosen();
}

void MainWindow::showHealth()
{
    {
        const QSignalBlocker blocker(m_list);
        m_list->clearSelection();
    }
    m_stack->setCurrentWidget(m_health);
}

void MainWindow::setState(const AppState &state)
{
    m_failed = false;
    m_state = state;
    m_activity.record(state, now());
    render();
}

void MainWindow::setFailed()
{
    // what was shown before may no longer be true
    m_failed = true;
    m_state.reset();
    m_list->clearState();
    m_health->setFailed();
    m_empty->setTextIfChanged(tr("The state could not be read"));
    m_stack->setCurrentWidget(m_empty);
    m_serviceDot->set(Tone::Failed);
    m_serviceText->setTextIfChanged(tr("The state could not be read"));
    m_serviceButton->hide();
    m_healthRow->hide();
}

void MainWindow::render()
{
    if (!m_state)
        return;
    const AppState &state = *m_state;
    m_list->setState(state, now());
    m_health->setState(state);
    fillSide();
    if (showsHealth())
        return;
    if (m_list->selectedKey().isEmpty()) {
        // the primary, or the first one
        for (int i = 0; i < m_list->count(); ++i) {
            const QString key = m_list->item(i)->data(ConnectionList::KeyRole).toString();
            if (!key.isEmpty() && !m_list->item(i)->isHidden()) {
                const QSignalBlocker blocker(m_list);
                m_list->select(key);
                break;
            }
        }
    }
    showChosen();
}

void MainWindow::fillSide()
{
    const AppState &state = *m_state;
    const ServiceState &s = state.service;
    Tone tone = Tone::Failed;
    QString text = tr("Service unreachable");
    QString button;
    switch (s.kind) {
    case ServiceState::Kind::Running:
        tone = Tone::Up;
        text = tr("Service running · %1").arg(s.version);
        break;
    case ServiceState::Kind::NotRunning:
        text = tr("Service not running");
        button = tr("Install…");
        break;
    case ServiceState::Kind::Outdated:
    case ServiceState::Kind::Unauthorized:
        tone = Tone::Warning;
        text = tr("Service needs an update");
        button = tr("Update…");
        break;
    case ServiceState::Kind::Failed:
        break;
    }
    m_serviceDot->set(tone);
    m_serviceText->setTextIfChanged(text);
    m_serviceText->setToolTip(Describe::service(s));
    m_serviceButton->setText(button);
    m_serviceButton->setVisible(!button.isEmpty() && ServiceInstaller::isAvailable());
    m_serviceButton->setEnabled(!m_installer.isRunning());

    const auto items = HealthPage::itemsOf(state);
    const bool serious = std::any_of(items.begin(), items.end(), [](const auto &i) {
        return i.first == Tone::Failed || i.first == Tone::Warning;
    });
    m_healthRow->show();
    m_healthDot->set(items.isEmpty() ? Tone::Up : (serious ? Tone::Warning : Tone::Idle), false);
    m_healthText->setTextIfChanged(items.isEmpty() ? tr("All clear")
                                                   : tr("%n thing(s) to look at", nullptr, int(items.size())));
}

void MainWindow::showChosen()
{
    if (!m_state)
        return;
    const QString key = m_list->selectedKey();
    const AppState &state = *m_state;
    for (const ConnectionRow &row : state.profiles + state.unmatched) {
        if (Describe::key(row) == key) {
            m_page->setRow(row, state, m_activity.of(key), now());
            m_stack->setCurrentWidget(m_page);
            return;
        }
    }
    m_empty->setTextIfChanged(state.profiles.isEmpty() && state.unmatched.isEmpty() ? tr("No profiles yet")
                                                                                    : tr("Choose a connection"));
    m_stack->setCurrentWidget(m_empty);
}

void MainWindow::installService()
{
    if (m_installer.isRunning())
        return;
    m_installer.install();
    m_serviceButton->setEnabled(false);
    m_health->setInstallable(ServiceInstaller::isAvailable(), true);
}

void MainWindow::installFinished(const QString &error)
{
    m_serviceButton->setEnabled(true);
    m_health->setInstallable(ServiceInstaller::isAvailable(), false);
    // back from macOS's password dialog
    if (isVisible())
        Platform::bringToFront(this);
    if (!error.isEmpty()) {
        auto *box = new QMessageBox(QMessageBox::Warning, windowTitle(), tr("The service could not be installed."),
                                    QMessageBox::Ok, this);
        box->setAttribute(Qt::WA_DeleteOnClose);
        box->setInformativeText(error);
        box->setTextFormat(Qt::PlainText);
        box->open();
        emit refreshRequested();
        return;
    }
    emit serviceInstalled();
}

void MainWindow::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    m_tick.start();
}

void MainWindow::hideEvent(QHideEvent *event)
{
    QWidget::hideEvent(event);
    m_tick.stop();
}
