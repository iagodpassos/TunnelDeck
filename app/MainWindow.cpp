#include "MainWindow.h"

#include "ConnectionList.h"
#include "Describe.h"
#include "HealthPage.h"
#include "HistoryPage.h"
#include "Platform.h"
#include "ProfileForm.h"
#include "Reopen.h"
#include "ServiceText.h"
#include "SettingsPage.h"
#include "SettingsStore.h"
#include "SetupAssistant.h"
#include "StarPrompt.h"
#include "TrustPrompt.h"
#include "UpdateCheck.h"
#include "VaultPrompt.h"
#include "ui/Widgets.h"

#include <QAbstractButton>
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QDateTime>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPainter>
#include <QPushButton>
#include <QRegularExpression>
#include <QStackedWidget>
#include <QSvgRenderer>
#include <QVBoxLayout>

using namespace std::chrono_literals;
using namespace Qt::StringLiterals;
using Theme::Tone;

// One of the places under the connections: Diagnostics, Settings, a new
// connection. Checked while it is the one shown.
class NavItem : public QAbstractButton
{
public:
    enum class Badge { None, Check, Count };

    NavItem(Icons::Name icon, const QString &title)
        : m_icon(icon)
    {
        setText(title);
        setCheckable(true);
        setFocusPolicy(Qt::TabFocus);
        setAttribute(Qt::WA_Hover);
        setAccessibleName(title);
    }

    void setSubtitle(const QString &subtitle)
    {
        if (subtitle == m_subtitle)
            return;
        const bool had = !m_subtitle.isEmpty();
        m_subtitle = subtitle;
        setAccessibleDescription(subtitle);
        if (had != !subtitle.isEmpty())
            updateGeometry();
        update();
    }
    QString subtitle() const { return m_subtitle; }

    void setBadge(Badge badge, Tone tone = Tone::Idle, const QString &text = {})
    {
        if (badge == m_badge && tone == m_tone && text == m_badgeText)
            return;
        m_badge = badge;
        m_tone = tone;
        m_badgeText = text;
        update();
    }
    // what the badge says: "✓", its number or "!"
    QString badgeText() const
    {
        return m_badge == Badge::Check ? u"✓"_s : m_badge == Badge::Count ? m_badgeText : QString();
    }

    QSize sizeHint() const override { return {240, m_subtitle.isEmpty() ? 34 : 44}; }
    QSize minimumSizeHint() const override { return sizeHint(); }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        const bool dark = Theme::isDark(this);
        const Theme::Surfaces &s = Theme::surfaces(dark);
        const QRectF box = QRectF(rect()).adjusted(8, 1, -8, -1);
        if (isChecked()) {
            QColor sel = Ui::accent(this);
            sel.setAlphaF(dark ? 0.30f : 0.16f);
            p.setPen(Qt::NoPen);
            p.setBrush(sel);
            p.drawRoundedRect(box, 8, 8);
        } else if (underMouse() || isDown()) {
            p.setPen(Qt::NoPen);
            p.setBrush(s.hover);
            p.drawRoundedRect(box, 8, 8);
        }
        if (hasFocus()) {
            p.setPen(QPen(Ui::accent(this), 2));
            p.setBrush(Qt::NoBrush);
            p.drawRoundedRect(box.adjusted(1, 1, -1, -1), 7, 7);
        }
        const qreal scale = devicePixelRatioF() > 1 ? devicePixelRatioF() : 2.0;
        const qreal icon = 16;
        p.drawPixmap(QPointF(box.left() + 11, box.center().y() - icon / 2),
                     Icons::pixmap(m_icon, isChecked() ? Ui::accent(this) : s.text2, int(icon), scale));

        // the badge, at the right
        qreal right = box.right() - 10;
        if (m_badge == Badge::Count) {
            const QFont font = Theme::font(0.78, QFont::Bold);
            const qreal w = qMax<qreal>(18, QFontMetricsF(font).horizontalAdvance(m_badgeText) + 10);
            const QRectF pill(right - w, box.center().y() - 9, w, 18);
            p.setPen(Qt::NoPen);
            p.setBrush(m_tone == Tone::Idle ? s.text3 : Theme::fill(m_tone, dark));
            p.drawRoundedRect(pill, 9, 9);
            p.setFont(font);
            // white is lost on yellow
            p.setPen(m_tone == Tone::Warning ? QColor(0x1d1d1f) : QColor(Qt::white));
            p.drawText(pill, Qt::AlignCenter, m_badgeText);
            right = pill.left() - 6;
        } else if (m_badge == Badge::Check) {
            const qreal size = 13;
            p.setOpacity(0.85);
            p.drawPixmap(QPointF(right - size, box.center().y() - size / 2),
                         Icons::pixmap(Icons::Name::Check, Theme::ink(Tone::Up, dark), int(size), scale));
            p.setOpacity(1);
            right -= size + 6;
        }

        const qreal left = box.left() + 11 + icon + 10;
        const QFont titleFont = Theme::font(1.0, isChecked() ? QFont::DemiBold : QFont::Normal);
        const QFont subFont = Theme::font(0.85);
        const QFontMetricsF tm(titleFont);
        const QFontMetricsF sm(subFont);
        const qreal height = tm.height() + (m_subtitle.isEmpty() ? 0 : sm.height());
        const qreal top = box.center().y() - height / 2;
        p.setFont(titleFont);
        p.setPen(s.text);
        p.drawText(QRectF(left, top, right - left, tm.height()), Qt::AlignLeft | Qt::AlignVCenter,
                   tm.elidedText(text(), Qt::ElideRight, right - left));
        if (!m_subtitle.isEmpty()) {
            p.setFont(subFont);
            p.setPen(s.text3);
            p.drawText(QRectF(left, top + tm.height(), right - left, sm.height()), Qt::AlignLeft | Qt::AlignVCenter,
                       sm.elidedText(m_subtitle, Qt::ElideRight, right - left));
        }
    }

private:
    Icons::Name m_icon;
    QString m_subtitle;
    Badge m_badge = Badge::None;
    Tone m_tone = Tone::Idle;
    QString m_badgeText;
};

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

// A line between the connections and the rest of the side.
class Hairline : public QWidget
{
public:
    Hairline() { setFixedHeight(1); }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.fillRect(rect().adjusted(14, 0, -14, 0), Theme::surfaces(Theme::isDark(this)).line);
    }
};

// A page of the window, with the room around it the others have.
QWidget *padded(QWidget *page)
{
    auto *box = new QWidget;
    auto *layout = new QVBoxLayout(box);
    layout->setContentsMargins(22, 18, 12, 8);
    layout->addWidget(page);
    return box;
}

qint64 now()
{
    return QDateTime::currentSecsSinceEpoch();
}

// The focused widget's own undo, copy, paste...: line edits and the log
// have them as slots.
void edit(const char *slot)
{
    QWidget *w = QApplication::focusWidget();
    if (!w)
        return;
    if (auto *label = qobject_cast<QLabel *>(w)) {
        if (qstrcmp(slot, "copy") == 0 && label->hasSelectedText())
            QGuiApplication::clipboard()->setText(label->selectedText());
        return;
    }
    const QByteArray signature = QByteArray(slot) + "()";
    if (w->metaObject()->indexOfSlot(signature.constData()) >= 0)
        QMetaObject::invokeMethod(w, slot);
}

// A menu item's words: an ampersand would be taken for a mnemonic.
QString menuText(const QString &text)
{
    return QString(text).replace(u'&', u"&&"_s);
}

} // namespace

MainWindow::MainWindow(SettingsStore *store, QWidget *parent)
    : QWidget(parent)
    , m_store(store)
{
    setWindowTitle(u"TunnelDeck"_s);
    resize(1000, 680);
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
    connect(m_list, &ConnectionList::chosen, this, &MainWindow::choose);

    m_historyItem = new NavItem(Icons::Name::Clock, tr("History"));
    m_healthItem = new NavItem(Icons::Name::Wrench, tr("Diagnostics"));
    m_settingsItem = new NavItem(Icons::Name::Gear, tr("Settings"));
    m_newItem = new NavItem(Icons::Name::Plus, tr("New Connection"));
    // checked by what is shown, not by the click
    for (NavItem *item : {m_historyItem, m_healthItem, m_settingsItem, m_newItem})
        connect(item, &QAbstractButton::clicked, item, [item] { item->setChecked(!item->isChecked()); });
    connect(m_historyItem, &QAbstractButton::clicked, this, &MainWindow::showHistory);
    connect(m_healthItem, &QAbstractButton::clicked, this, &MainWindow::showHealth);
    connect(m_settingsItem, &QAbstractButton::clicked, this, &MainWindow::showSettings);
    connect(m_newItem, &QAbstractButton::clicked, this, &MainWindow::showAssistant);

    auto *sideLayout = new QVBoxLayout(side);
    sideLayout->setContentsMargins(0, 14, 0, 10);
    sideLayout->setSpacing(4);
    auto *searchRow = new QHBoxLayout;
    searchRow->setContentsMargins(12, 0, 12, 4);
    searchRow->addWidget(searchBox);
    sideLayout->addLayout(searchRow);
    sideLayout->addWidget(m_list, 1);
    sideLayout->addSpacing(4);
    sideLayout->addWidget(new Hairline);
    sideLayout->addSpacing(4);
    sideLayout->addWidget(m_historyItem);
    sideLayout->addWidget(m_healthItem);
    sideLayout->addWidget(m_settingsItem);
    sideLayout->addWidget(m_newItem);

    // ---- what needs doing, over everything
    m_banner = new Ui::Card;
    m_banner->setRadius(12);
    m_bannerText = new Ui::Text;
    m_bannerText->setWordWrap(true);
    m_bannerButton = new Ui::Button({}, Ui::Button::Kind::Primary);
    connect(m_bannerButton, &QPushButton::clicked, this, [this] {
        if (m_bannerAction == u"health") {
            showHealth();
        } else if (m_bannerAction == u"license") {
            showSettings();
            if (m_view == View::Settings)
                m_settings->showLicense();
        } else {
            installService();
        }
    });
    auto *bannerLayout = new QHBoxLayout(m_banner);
    bannerLayout->setContentsMargins(16, 10, 10, 10);
    bannerLayout->setSpacing(12);
    bannerLayout->addWidget(m_bannerText, 1);
    bannerLayout->addWidget(m_bannerButton);
    m_banner->hide();

    // ---- the pages
    m_configuration = new ProfileForm(store);
    m_configuration->setHeadless(true);
    m_page = new ConnectionPage(m_configuration);
    connect(m_page, &ConnectionPage::connectRequested, this, &MainWindow::connectRequested);
    connect(m_page, &ConnectionPage::disconnectRequested, this, &MainWindow::disconnectRequested);
    connect(m_page, &ConnectionPage::codeAnswered, this, &MainWindow::codeAnswered);
    connect(m_page, &ConnectionPage::signInRequested, this, &MainWindow::signInRequested);
    connect(m_page, &ConnectionPage::signInCancelled, this, &MainWindow::signInCancelled);
    connect(m_page, &ConnectionPage::keepUpStopped, this, &MainWindow::keepUpStopped);
    connect(m_page, &ConnectionPage::tabChanged, this, [this](ConnectionPage::Tab tab) {
        if (tab == ConnectionPage::Configuration)
            loadConfiguration();
        updateMenus();
    });
    connect(m_configuration, &ProfileForm::saved, this, [this](const QString &id) {
        const ConnectionRow *row = shownRow();
        if (!row || row->id != id)
            m_pendingSelect = id;
    });
    connect(m_configuration, &ProfileForm::removed, this, [this] {
        // on to the primary, at a glance
        m_shownKey.clear();
        m_page->showTab(ConnectionPage::Overview);
        setView(View::Empty);
        render();
    });

    m_health = new HealthPage;
    m_health->setInstallable(ServiceInstaller::isAvailable(), false);
    connect(m_health, &HealthPage::installRequested, this, &MainWindow::installService);
    connect(m_health, &HealthPage::toolsRequested, m_store, &SettingsStore::readTools);
    connect(m_health, &HealthPage::cleanRequested, m_store, &SettingsStore::clean);
    connect(m_store, &SettingsStore::cleaned, m_health, &HealthPage::setCleaned);
    connect(m_store, &SettingsStore::toolsRead, this, [this](const QJsonObject &result) {
        m_health->setTools(result, m_data[u"profiles"_s].toArray(), m_data[u"onepassword_on"_s].toBool());
    });
    connect(&m_installer, &ServiceInstaller::finished, this, &MainWindow::installFinished);

    m_settings = new SettingsPage(store);

    m_history = new HistoryPage(store);
    connect(m_history, &HistoryPage::settingsRequested, this, &MainWindow::showSettings);

    m_new = new ProfileForm(store);
    connect(m_new, &ProfileForm::saved, this, [this](const QString &id) {
        m_pendingSelect = id;
        m_page->showTab(ConnectionPage::Overview);
        render();
    });
    connect(m_new, &ProfileForm::cancelled, this, [this] {
        setView(m_shownKey.isEmpty() ? View::Empty : View::Connection);
        render();
    });

    m_assistant = new SetupAssistant(store);
    connect(m_assistant, &SetupAssistant::finished, this, [this](const QString &id, bool connectNow) {
        m_pendingSelect = id;
        m_page->showTab(ConnectionPage::Overview);
        reloadSettings();
        render();
        // the last step of adding one: seeing it work
        if (connectNow)
            QMetaObject::invokeMethod(this, [this, id] { emit connectRequested(id); }, Qt::QueuedConnection);
    });
    connect(m_assistant, &SetupAssistant::cancelled, this, [this] {
        setView(m_shownKey.isEmpty() ? View::Empty : View::Connection);
        render();
    });
    connect(m_assistant, &SetupAssistant::manualRequested, this, &MainWindow::showNew);
    // the service runs copies of the programs it was told of when installed
    connect(m_assistant, &SetupAssistant::toolFound, this, &MainWindow::installService);

    m_empty = new QWidget;
    m_emptyBadge = new Ui::Badge(Icons::Name::Shield, QColor(0x0a84ff), QColor(0x5856d6), 60);
    m_emptyText = new Ui::Text(tr("Reading the state…"), 1.1, QFont::Normal, Ui::Text::Ink::Secondary);
    m_emptyText->setAlignment(Qt::AlignCenter);
    m_emptyText->setWordWrap(true);
    m_emptyHint = new Ui::Text(tr("TunnelDeck asks one thing at a time: all you need is the file, or the address "
                                  "and the password, that you were given."),
                               1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    m_emptyHint->setAlignment(Qt::AlignCenter);
    m_emptyHint->setWordWrap(true);
    m_emptyHint->setFixedWidth(420);
    m_emptyAdd = new Ui::Button(tr("Add a VPN"), Ui::Button::Kind::Primary);
    m_emptyAdd->setGlyph(Icons::Name::Plus);
    m_emptyAdd->setLarge(true);
    connect(m_emptyAdd, &QPushButton::clicked, this, &MainWindow::showAssistant);
    m_emptyDrop = new Ui::Text(tr("or drop an .ovpn file anywhere in this window"), 0.92, QFont::Normal,
                               Ui::Text::Ink::Faint);
    m_emptyDrop->setAlignment(Qt::AlignCenter);
    for (QWidget *w : {static_cast<QWidget *>(m_emptyBadge), static_cast<QWidget *>(m_emptyHint),
                       static_cast<QWidget *>(m_emptyAdd), static_cast<QWidget *>(m_emptyDrop)})
        w->hide();
    auto *emptyLayout = new QVBoxLayout(m_empty);
    emptyLayout->setSpacing(0);
    emptyLayout->addStretch(2);
    emptyLayout->addWidget(m_emptyBadge, 0, Qt::AlignHCenter);
    emptyLayout->addSpacing(16);
    emptyLayout->addWidget(m_emptyText);
    emptyLayout->addSpacing(6);
    // between two springs: a wrapped label aligned by the layout is cut short
    auto *hintRow = new QHBoxLayout;
    hintRow->addStretch(1);
    hintRow->addWidget(m_emptyHint);
    hintRow->addStretch(1);
    emptyLayout->addLayout(hintRow);
    emptyLayout->addSpacing(20);
    emptyLayout->addWidget(m_emptyAdd, 0, Qt::AlignHCenter);
    emptyLayout->addSpacing(10);
    emptyLayout->addWidget(m_emptyDrop);
    emptyLayout->addStretch(3);

    // in the order of View
    m_stack = new QStackedWidget;
    m_stack->addWidget(m_empty);
    m_stack->addWidget(m_page);
    m_stack->addWidget(padded(m_health));
    m_stack->addWidget(padded(m_settings));
    m_stack->addWidget(padded(m_new));
    m_stack->addWidget(padded(m_history));
    m_stack->addWidget(m_assistant);
    setAcceptDrops(true);

    auto *main = new Surface;
    auto *mainLayout = new QVBoxLayout(main);
    mainLayout->setContentsMargins(0, 0, 0, 0);
    mainLayout->setSpacing(0);
    auto *bannerRow = new QHBoxLayout;
    bannerRow->setContentsMargins(22, 14, 22, 0);
    bannerRow->addWidget(m_banner);
    mainLayout->addLayout(bannerRow);
    // a newer version, when one came out: under what needs doing
    m_update = new UpdateStrip(false);
    auto *updateRow = new QHBoxLayout;
    updateRow->setContentsMargins(22, 12, 22, 0);
    updateRow->addWidget(m_update);
    mainLayout->addLayout(updateRow);
    mainLayout->addWidget(m_stack, 1);

    auto *layout = new QHBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    layout->addWidget(side);
    layout->addWidget(main, 1);

    buildMenus();
    // on a Mac it goes up to the top of the screen
    layout->setMenuBar(m_menuBar);

    connect(m_store, &SettingsStore::changed, this, &MainWindow::reloadSettings);
    // what the license allows shows at once
    connect(m_store, &SettingsStore::licenseChanged, this, &MainWindow::refreshRequested);

    // the times shown move on
    m_tick.setInterval(1s);
    connect(&m_tick, &QTimer::timeout, this, &MainWindow::render);
    setView(View::Empty);
}

// ---- the menu bar

void MainWindow::buildMenus()
{
    m_menuBar = new QMenuBar(this);
    const auto item = [this](QMenu *menu, const QString &text, const QKeySequence &keys, auto slot) {
        QAction *a = menu->addAction(text);
        a->setShortcut(keys);
        connect(a, &QAction::triggered, this, slot);
        return a;
    };

    QMenu *file = m_menuBar->addMenu(tr("File"));
    item(file, tr("New Connection", "menu"), QKeySequence::New, [this] { showAssistant(); });
    file->addSeparator();
    item(file, tr("Close Window"), QKeySequence::Close, [this] { close(); });
    file->addSeparator();
    // in the app's menu on a Mac; the tunnels stay up
    QAction *quit = item(file, tr("Quit TunnelDeck"), QKeySequence::Quit, [this] { emit quitRequested(); });
    quit->setMenuRole(QAction::QuitRole);

    QMenu *editMenu = m_menuBar->addMenu(tr("Edit"));
    item(editMenu, tr("Undo"), QKeySequence::Undo, [] { edit("undo"); });
    item(editMenu, tr("Redo"), QKeySequence::Redo, [] { edit("redo"); });
    editMenu->addSeparator();
    item(editMenu, tr("Cut"), QKeySequence::Cut, [] { edit("cut"); });
    item(editMenu, tr("Copy"), QKeySequence::Copy, [] { edit("copy"); });
    item(editMenu, tr("Paste"), QKeySequence::Paste, [] { edit("paste"); });
    item(editMenu, tr("Select All"), QKeySequence::SelectAll, [] { edit("selectAll"); });
    editMenu->addSeparator();
    item(editMenu, tr("Find"), QKeySequence::Find, [this] {
        m_search->setFocus(Qt::ShortcutFocusReason);
        m_search->selectAll();
    });
    editMenu->addSeparator();
    // in the app's menu on a Mac
    QAction *prefs = item(editMenu, tr("Settings…"), QKeySequence::Preferences, [this] { showSettings(); });
    prefs->setMenuRole(QAction::PreferencesRole);

    QMenu *connection = m_menuBar->addMenu(tr("Connection"));
    m_toggle = item(connection, tr("Connect"), QKeySequence(), [this] { toggleConnection(); });
    m_code = item(connection, tr("Enter Code…"), QKeySequence(), [this] {
        if (const ConnectionRow *row = shownRow())
            showCode(row->id);
    });
    m_signIn = item(connection, tr("Show Sign-In"), QKeySequence(), [this] {
        if (const ConnectionRow *row = shownRow())
            emit signInRequested(row->id);
    });
    connection->addSeparator();
    m_copyRoutes = item(connection, tr("Copy Routes"), QKeySequence(), [this] {
        if (const ConnectionRow *row = shownRow())
            QGuiApplication::clipboard()->setText(row->routes.join(u'\n'));
    });
    m_copyStatus = item(connection, tr("Copy Status"), QKeySequence(), [this] {
        if (const ConnectionRow *row = shownRow())
            QGuiApplication::clipboard()->setText(Describe::name(*row) + u": "_s + Describe::status(*row));
    });
    connection->addSeparator();
    m_remove = item(connection, tr("Remove…"), QKeySequence(), [this] {
        if (m_view != View::Connection)
            return;
        m_page->showTab(ConnectionPage::Configuration);
        loadConfiguration();
        m_configuration->removeCurrent();
    });

    m_connectionsMenu = m_menuBar->addMenu(tr("Connections"));

    QMenu *viewMenu = m_menuBar->addMenu(tr("View"));
    const QString tabNames[] = {tr("Overview"), tr("Routes"), tr("Log"), tr("Configuration")};
    for (int i = 0; i < 4; ++i) {
        m_tabs.append(item(viewMenu, tabNames[i], QKeySequence(Qt::CTRL | Qt::Key(Qt::Key_1 + i)), [this, i] {
            if (m_view == View::Connection)
                m_page->showTab(ConnectionPage::Tab(i));
        }));
    }
    viewMenu->addSeparator();
    item(viewMenu, tr("History"), QKeySequence(Qt::CTRL | Qt::Key_5), [this] { showHistory(); });
    item(viewMenu, tr("Diagnostics"), QKeySequence(), [this] { showHealth(); });
    viewMenu->addSeparator();
    item(viewMenu, tr("Refresh"), QKeySequence::Refresh, [this] { emit refreshRequested(); });

    m_windowMenu = m_menuBar->addMenu(tr("Window"));
    item(m_windowMenu, tr("Minimize"), QKeySequence(Qt::CTRL | Qt::Key_M), [this] { showMinimized(); });
    item(m_windowMenu, tr("Zoom"), QKeySequence(), [this] { isMaximized() ? showNormal() : showMaximized(); });
    m_windowMenu->addSeparator();

    m_helpMenu = m_menuBar->addMenu(tr("Help"));
    item(m_helpMenu, tr("Diagnostics"), QKeySequence(), [this] { showHealth(); });
    item(m_helpMenu, tr("Star TunnelDeck on GitHub"), QKeySequence(), [] { StarPrompt::instance()->openPage(); });
    // in the app's menu on a Mac
    QAction *about = item(m_helpMenu, tr("About TunnelDeck"), QKeySequence(), [this] { this->about(); });
    about->setMenuRole(QAction::AboutRole);

    updateMenus();
}

void MainWindow::updateMenus()
{
    const ConnectionRow *row = m_view == View::Connection ? shownRow() : nullptr;
    const bool ours = row && !row->id.isEmpty();
    if (row && row->managed && !row->failed() && !row->pending) {
        m_toggle->setText(tr("Disconnect"));
        m_toggle->setEnabled(row->session != u"disconnecting");
    } else {
        m_toggle->setText(row && row->failed() ? tr("Connect Again") : tr("Connect"));
        m_toggle->setEnabled(row && !row->pending && row->connectable());
    }
    m_code->setEnabled(row && row->needsCode());
    m_signIn->setEnabled(row && row->pending && row->kind == u"cisco" && !row->pendingText.isEmpty());
    m_copyRoutes->setEnabled(row && !row->routes.isEmpty());
    m_copyStatus->setEnabled(row);
    m_remove->setEnabled(ours && !row->managed && !row->pending);
    for (QAction *a : std::as_const(m_tabs))
        a->setEnabled(ours);
    fillConnectionsMenu();
}

void MainWindow::fillConnectionsMenu()
{
    QList<const ConnectionRow *> groups[3];
    if (m_state) {
        for (const ConnectionRow &r : m_state->profiles)
            groups[r.primary ? 0 : 1].append(&r);
        for (const ConnectionRow &r : m_state->unmatched)
            groups[2].append(&r);
    }
    // made again only when something in it changed
    QString signature;
    for (const auto &group : groups) {
        for (const ConnectionRow *r : group)
            signature += Describe::key(*r) + u'\x1e' + Describe::name(*r) + (r->connected() ? u'1' : u'0');
        signature += u'\x1d';
    }
    if (signature == m_connectionsShown && !m_connectionsMenu->isEmpty())
        return;
    m_connectionsShown = signature;
    m_connectionsMenu->clear();
    bool any = false;
    for (const auto &group : groups) {
        if (group.isEmpty())
            continue;
        if (any)
            m_connectionsMenu->addSeparator();
        any = true;
        for (const ConnectionRow *r : group) {
            QAction *a = m_connectionsMenu->addAction(menuText(Describe::name(*r)));
            a->setCheckable(true);
            a->setChecked(r->connected());
            const QString key = Describe::key(*r);
            connect(a, &QAction::triggered, this, [this, key, a] {
                // a click is no reason to change the mark
                a->setChecked(!a->isChecked());
                showConnection(key);
                present();
            });
        }
    }
    if (!any)
        m_connectionsMenu->addAction(tr("No connections yet"))->setEnabled(false);
}

void MainWindow::toggleConnection()
{
    const ConnectionRow *row = shownRow();
    if (!row || row->id.isEmpty())
        return;
    if (row->managed && !row->failed())
        emit disconnectRequested(row->id);
    else if (row->connectable())
        emit connectRequested(row->id);
}

void MainWindow::about()
{
    const QString service = m_state ? Describe::service(m_state->service) : tr("The state could not be read");
    // the app's icon, from the same drawing as the bundle's
    const qreal ratio = devicePixelRatioF();
    QPixmap icon(QSize(72, 72) * ratio);
    icon.fill(Qt::transparent);
    icon.setDevicePixelRatio(ratio);
    {
        QPainter painter(&icon);
        QSvgRenderer(u":/icon/tunneldeck.svg"_s).render(&painter, QRectF(0, 0, 72, 72));
    }
    auto *box = new QMessageBox(this);
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setWindowTitle(tr("About TunnelDeck"));
    const QString license = m_state ? Describe::license(m_state->license) : QString();
    box->setText(tr("<h3>TunnelDeck %1</h3><p>Every client's VPN in one place, each with its own routes and "
                    "DNS.</p><p>%2</p><p>%3</p><p><a href=\"%4\">%5</a></p>")
                     .arg(QCoreApplication::applicationVersion(), service.toHtmlEscaped(), license.toHtmlEscaped(),
                          StarPrompt::page().toString(), StarPrompt::page().toString(QUrl::RemoveScheme).mid(2)));
    box->setIconPixmap(icon);
    box->setStandardButtons(QMessageBox::Ok);
    box->open();
}

// ---- what is shown

void MainWindow::unlockToConnect(const QString &profileId, bool missing)
{
    if (m_unlocking)
        return;
    m_unlocking = true;
    present();
    const bool open = VaultPrompt::ask(m_store, missing ? VaultPrompt::Mode::Create : VaultPrompt::Mode::Unlock, this);
    m_unlocking = false;
    if (open)
        emit connectRequested(profileId);
}

void MainWindow::present()
{
    Platform::bringToFront(this);
}

QString MainWindow::banner() const
{
    return m_banner->isHidden() ? QString() : m_bannerText->text();
}

QString MainWindow::healthSummary() const
{
    return m_healthItem->subtitle();
}

QString MainWindow::healthBadge() const
{
    return m_healthItem->badgeText();
}

const ConnectionRow *MainWindow::shownRow() const
{
    if (!m_state || m_shownKey.isEmpty())
        return nullptr;
    for (const QList<ConnectionRow> *rows : {&m_state->profiles, &m_state->unmatched}) {
        for (const ConnectionRow &row : *rows) {
            if (Describe::key(row) == m_shownKey)
                return &row;
        }
    }
    return nullptr;
}

void MainWindow::setView(View view)
{
    m_view = view;
    m_stack->setCurrentIndex(int(view));
    m_historyItem->setChecked(view == View::History);
    m_healthItem->setChecked(view == View::Health);
    m_settingsItem->setChecked(view == View::Settings);
    m_newItem->setChecked(view == View::New || view == View::Assistant);
    if (view != View::Connection) {
        const QSignalBlocker blocker(m_list);
        m_list->clearSelection();
    }
    fillBanner();
    updateMenus();
}

bool MainWindow::editing() const
{
    return (m_view == View::Connection && m_configuration->isDirty()) || (m_view == View::New && m_new->isDirty());
}

bool MainWindow::leave()
{
    if (m_view == View::Connection && m_configuration->isDirty())
        return m_configuration->settle();
    if (m_view == View::New && m_new->isDirty())
        return m_new->settle();
    return true;
}

void MainWindow::choose(const QString &key)
{
    if (m_view == View::Connection && key == m_shownKey)
        return;
    if (!leave()) {
        // back to what is still being edited
        const QSignalBlocker blocker(m_list);
        if (m_view == View::Connection)
            m_list->select(m_shownKey);
        else
            m_list->clearSelection();
        return;
    }
    m_shownKey = key;
    setView(View::Connection);
    showChosen();
}

void MainWindow::showConnection(const QString &key, std::optional<ConnectionPage::Tab> tab)
{
    const bool same = m_view == View::Connection && key == m_shownKey;
    if (!same && !leave())
        return;
    const QString before = m_shownKey;
    m_shownKey = key;
    if (m_state && !shownRow()) {
        // gone already
        m_shownKey = before;
        return;
    }
    setView(View::Connection);
    showChosen();
    if (tab)
        m_page->showTab(*tab);
}

void MainWindow::showHealth()
{
    if (m_view != View::Health && !leave()) {
        setView(m_view);
        return;
    }
    ensureData();
    setView(View::Health);
    if (!m_health->toolsRead()) {
        m_health->readingTools();
        m_store->readTools();
    }
}

void MainWindow::showHistory()
{
    if (m_view != View::History && !leave()) {
        setView(m_view);
        return;
    }
    // shown: it asks the service itself
    setView(View::History);
}

void MainWindow::showSettings()
{
    if (m_view != View::Settings && !leave()) {
        setView(m_view);
        return;
    }
    ensureData();
    setView(View::Settings);
}

void MainWindow::showNew()
{
    if (m_view == View::New) {
        setView(m_view);
        return;
    }
    if (!leave()) {
        setView(m_view);
        return;
    }
    ensureData();
    if (!m_new->isDrafting())
        m_new->startNew();
    setView(View::New);
}

void MainWindow::showAssistant()
{
    if (m_view == View::Assistant || !leave()) {
        setView(m_view);
        return;
    }
    ensureData();
    m_assistant->restart();
    setView(View::Assistant);
}

void MainWindow::openFile(const QString &path)
{
    if (m_view != View::Assistant && !leave())
        return;
    ensureData();
    setView(View::Assistant);
    m_assistant->offerFile(path);
    present();
}

void MainWindow::dragEnterEvent(QDragEnterEvent *event)
{
    if (!SetupAssistant::configurationIn(event->mimeData()).isEmpty())
        event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent *event)
{
    const QString path = SetupAssistant::configurationIn(event->mimeData());
    if (path.isEmpty())
        return;
    event->acceptProposedAction();
    openFile(path);
}

void MainWindow::setState(const AppState &state)
{
    m_failed = false;
    m_state = state;
    m_activity.record(state, now());
    render();
    offerCodes();
    offerTrust();
}

QString MainWindow::untrustedCertificate(const QString &profileId) const
{
    if (!m_state)
        return {};
    static const QRegularExpression said(u"certificate is not trusted: .*\\b([0-9a-f]{64})\\b"_s);
    for (const ConnectionRow &row : m_state->profiles) {
        if (row.id != profileId || row.session != u"failed")
            continue;
        const auto match = said.match(row.detail);
        if (!match.hasMatch())
            return {};
        for (const QJsonValue &p : m_data[u"profiles"_s].toArray()) {
            if (p[u"id"_s].toString() == profileId && p[u"credential"_s][u"source"_s].toString() == u"local")
                return match.captured(1);
        }
    }
    return {};
}

void MainWindow::trustCertificate(const QString &profileId, const QString &digest)
{
    for (const QJsonValue &v : m_data[u"profiles"_s].toArray()) {
        if (v[u"id"_s].toString() != profileId)
            continue;
        QJsonObject profile = v.toObject();
        QJsonObject credential = profile.value(u"credential"_s).toObject();
        QJsonObject fields = credential.value(u"fields"_s).toObject();
        const QString known = fields.value(u"trusted_cert"_s).toString().trimmed();
        fields[u"trusted_cert"_s] = known.isEmpty() ? digest : known + u' ' + digest;
        credential[u"fields"_s] = fields;
        profile[u"credential"_s] = credential;
        if (m_store->putProfile(profile, profileId)[u"ok"_s].toBool()) {
            reloadSettings();
            emit connectRequested(profileId);
        }
        return;
    }
}

// A server whose certificate no authority vouches for, as most FortiGates
// are: asked once for each certificate, in words, in place of a field to
// fill in.
void MainWindow::offerTrust()
{
    for (const ConnectionRow &row : m_state->profiles) {
        if (row.session != u"failed" || !row.detail.contains(u"certificate is not trusted"))
            continue;
        ensureData();
        const QString digest = untrustedCertificate(row.id);
        if (digest.isEmpty() || m_trustAsked.value(row.id) == digest)
            continue;
        m_trustAsked[row.id] = digest;
        auto *sheet = new TrustPrompt(row.name, digest, this);
        sheet->setObjectName(u"trustQuestion"_s);
        sheet->setAttribute(Qt::WA_DeleteOnClose);
        const QString id = row.id;
        connect(sheet, &QDialog::accepted, this, [this, id, digest] { trustCertificate(id, digest); });
        present();
        sheet->open();
        return;
    }
}

void MainWindow::offerCodes()
{
    QHash<QString, qint64> asked;
    QString fresh;
    for (const ConnectionRow &row : m_state->profiles) {
        if (!row.needsCode())
            continue;
        asked.insert(row.id, row.codeUntil);
        // the gateway asks again: a new code, shown again
        if (m_codesAsked.value(row.id) != row.codeUntil && row.codeUntil > now() && fresh.isEmpty())
            fresh = row.id;
    }
    m_codesAsked = asked;
    if (fresh.isEmpty())
        return;
    // it comes whatever app is in front, as the code is wanted now; an edit
    // in course keeps its place, and the side shows what waits
    if (editing())
        present();
    else
        showCode(fresh);
}

void MainWindow::showSignIn(const QString &profileId, QWidget *view)
{
    if (!view)
        return;
    m_page->setSignIn(profileId, view);
    if (!m_state) {
        present();
        return;
    }
    for (const ConnectionRow &row : m_state->profiles) {
        if (row.id != profileId)
            continue;
        const QString key = Describe::key(row);
        // an edit in course keeps its place: the side shows what waits
        if (!editing() || (m_view == View::Connection && m_shownKey == key))
            showConnection(key);
        present();
        return;
    }
}

void MainWindow::showCode(const QString &profileId)
{
    if (!m_state)
        return;
    for (const ConnectionRow &row : m_state->profiles) {
        if (row.id != profileId)
            continue;
        showConnection(Describe::key(row));
        present();
        if (m_view == View::Connection && m_shownKey == Describe::key(row))
            m_page->focusCode();
        return;
    }
}

void MainWindow::setFailed()
{
    // what was shown before may no longer be true
    m_failed = true;
    m_state.reset();
    m_list->clearState();
    m_health->setFailed();
    if (m_view == View::Connection || m_view == View::Empty) {
        m_emptyText->setTextIfChanged(tr("The state could not be read"));
        for (QWidget *w : {static_cast<QWidget *>(m_emptyBadge), static_cast<QWidget *>(m_emptyHint),
                           static_cast<QWidget *>(m_emptyAdd), static_cast<QWidget *>(m_emptyDrop)})
            w->hide();
        setView(View::Empty);
    }
    fillSide();
    fillBanner();
    updateMenus();
}

void MainWindow::render()
{
    if (!m_state)
        return;
    const AppState &state = *m_state;
    m_list->setState(state, now());
    m_health->setState(state);
    m_history->setState(state);
    m_settings->setLicense(state.license);
    QSet<QString> busy;
    for (const ConnectionRow &row : state.profiles) {
        if (row.managed || row.pending)
            busy.insert(row.id);
    }
    m_configuration->setBusy(busy);
    m_new->setBusy(busy);
    fillSide();

    // a profile just added, once the state has it
    if (!m_pendingSelect.isEmpty()) {
        for (const ConnectionRow &row : state.profiles) {
            if (row.id == m_pendingSelect) {
                m_shownKey = Describe::key(row);
                m_pendingSelect.clear();
                setView(View::Connection);
                break;
            }
        }
    }
    if (m_view == View::Connection || m_view == View::Empty) {
        if (!shownRow() && m_pendingSelect.isEmpty()) {
            // the primary, or the first one
            m_shownKey.clear();
            for (int i = 0; i < m_list->count(); ++i) {
                const QString key = m_list->item(i)->data(ConnectionList::KeyRole).toString();
                if (!key.isEmpty() && !m_list->item(i)->isHidden()) {
                    m_shownKey = key;
                    break;
                }
            }
        }
        showChosen();
    }
    fillBanner();
    updateMenus();
}

void MainWindow::fillSide()
{
    using Badge = NavItem::Badge;
    if (m_failed || !m_state) {
        m_healthItem->setSubtitle(m_failed ? tr("The state could not be read") : QString());
        m_healthItem->setBadge(m_failed ? Badge::Count : Badge::None, Tone::Failed, u"!"_s);
        return;
    }
    const ServiceState &s = m_state->service;
    m_healthItem->setToolTip(Describe::service(s));
    switch (s.kind) {
    case ServiceState::Kind::Running: {
        const auto items = HealthPage::itemsOf(*m_state);
        const bool serious = std::any_of(items.begin(), items.end(), [](const auto &i) {
            return i.first == Tone::Failed || i.first == Tone::Warning;
        });
        if (items.isEmpty()) {
            m_healthItem->setSubtitle(tr("All clear"));
            m_healthItem->setBadge(Badge::Check);
        } else {
            m_healthItem->setSubtitle(tr("%n thing(s) to look at", nullptr, int(items.size())));
            m_healthItem->setBadge(Badge::Count, serious ? Tone::Warning : Tone::Idle, QString::number(items.size()));
        }
        return;
    }
    case ServiceState::Kind::NotRunning:
        m_healthItem->setSubtitle(tr("Service not running"));
        m_healthItem->setBadge(Badge::Count, Tone::Failed, u"!"_s);
        return;
    case ServiceState::Kind::Outdated:
    case ServiceState::Kind::Unauthorized:
        m_healthItem->setSubtitle(tr("Service needs an update"));
        m_healthItem->setBadge(Badge::Count, Tone::Warning, u"!"_s);
        return;
    case ServiceState::Kind::Replaced:
        m_healthItem->setSubtitle(tr("TunnelDeck was updated"));
        m_healthItem->setBadge(Badge::Count, Tone::Warning, u"!"_s);
        return;
    case ServiceState::Kind::Failed:
        break;
    }
    m_healthItem->setSubtitle(tr("Service unreachable"));
    m_healthItem->setBadge(Badge::Count, Tone::Failed, u"!"_s);
}

void MainWindow::fillBanner()
{
    std::optional<Tone> tone;
    QString text;
    QString button;
    QString action;
    if (m_failed) {
        tone = Tone::Failed;
        text = tr("The state could not be read: the service may be down.");
        button = tr("Diagnostics");
        action = u"health"_s;
    } else if (m_state) {
        const ServiceState &s = m_state->service;
        switch (s.kind) {
        case ServiceState::Kind::Running:
            break;
        case ServiceState::Kind::NotRunning:
            tone = Tone::Failed;
            text = tr("The service is not running, so nothing can connect.");
            button = tr("Install…");
            break;
        case ServiceState::Kind::Outdated:
            tone = Tone::Warning;
            text = tr("The service needs an update to work with this version of TunnelDeck.");
            button = tr("Update…");
            break;
        case ServiceState::Kind::Unauthorized:
            tone = Tone::Warning;
            text = tr("This copy of TunnelDeck is not registered with the service yet.");
            button = tr("Update…");
            break;
        case ServiceState::Kind::Replaced:
            tone = Tone::Warning;
            text = tr("TunnelDeck was updated: open it again to use the new version. The connections stay up.");
            button = tr("Open Again");
            break;
        case ServiceState::Kind::Failed:
            tone = Tone::Failed;
            text = tr("The service could not be reached.");
            button = tr("Diagnostics");
            action = u"health"_s;
            break;
        }
        // nothing to install with outside the app's bundle
        if (!button.isEmpty() && action.isEmpty() && s.kind != ServiceState::Kind::Replaced
            && !ServiceInstaller::isAvailable())
            button.clear();
    }
    if (!tone && !m_loadProblem.isEmpty()) {
        tone = Tone::Failed;
        text = m_loadProblem;
    }
    // the license, when it stops new connections or is about to; Settings
    // says it all itself
    bool license = false;
    if (!tone && m_state) {
        const LicenseInfo &l = m_state->license;
        const bool soon = l.state == LicenseInfo::State::Trial && l.daysLeft <= 14;
        if (soon || l.state == LicenseInfo::State::Grace || l.state == LicenseInfo::State::Required) {
            tone = Describe::tone(l);
            text = Describe::license(l);
            button = tr("License…");
            action = u"license"_s;
            license = true;
        }
    }
    // the Diagnostics page says it all itself
    m_banner->setVisible(tone && m_view != View::Health && !(license && m_view == View::Settings));
    if (!tone)
        return;
    m_bannerAction = action;
    m_banner->setToneFill(*tone);
    m_bannerText->setTextIfChanged(text);
    m_bannerButton->setText(button);
    m_bannerButton->setVisible(!button.isEmpty());
    m_bannerButton->setEnabled(!m_installer.isRunning());
}

void MainWindow::showChosen()
{
    if (!m_state)
        return;
    const AppState &state = *m_state;
    const ConnectionRow *row = shownRow();
    if (!row) {
        const bool none = state.profiles.isEmpty() && state.unmatched.isEmpty();
        m_emptyText->setTextIfChanged(none ? tr("Add your first VPN") : tr("Choose a connection"));
        // an invitation, in place of a blank page, the first time
        m_emptyText->setFont(none ? Theme::font(1.6, QFont::Bold) : Theme::font(1.1));
        m_emptyText->setInk(none ? Ui::Text::Ink::Primary : Ui::Text::Ink::Secondary);
        for (QWidget *w : {static_cast<QWidget *>(m_emptyBadge), static_cast<QWidget *>(m_emptyHint),
                           static_cast<QWidget *>(m_emptyAdd), static_cast<QWidget *>(m_emptyDrop)})
            w->setVisible(none);
        if (m_view != View::Empty)
            setView(View::Empty);
        return;
    }
    if (m_list->selectedKey() != m_shownKey) {
        const QSignalBlocker blocker(m_list);
        m_list->select(m_shownKey);
    }
    m_page->setRow(*row, state, m_activity.of(m_shownKey), now());
    if (m_view != View::Connection)
        setView(View::Connection);
    if (m_page->tab() == ConnectionPage::Configuration)
        loadConfiguration();
}

void MainWindow::ensureData()
{
    if (!m_dataRead)
        reloadSettings();
}

void MainWindow::reloadSettings()
{
    const QJsonObject data = m_store->load();
    m_dataRead = true;
    const bool ok = data[u"ok"_s].toBool();
    for (QWidget *w : {static_cast<QWidget *>(m_settings), static_cast<QWidget *>(m_configuration),
                       static_cast<QWidget *>(m_new)})
        w->setEnabled(ok);
    if (!ok) {
        m_loadProblem = tr("The profiles could not be read: %1. Mend the file, or move it away.")
                            .arg(ServiceText::translate(data[u"error"_s].toString()));
        fillBanner();
        return;
    }
    m_loadProblem.clear();
    m_data = data;
    m_settings->setData(data);
    m_configuration->setData(data);
    m_new->setData(data);
    m_assistant->setData(data);
    fillBanner();
}

void MainWindow::loadConfiguration()
{
    const ConnectionRow *row = shownRow();
    if (!row || row->id.isEmpty() || !m_pendingSelect.isEmpty())
        return;
    if (m_configuration->current() == row->id || m_configuration->isDirty())
        return;
    ensureData();
    m_configuration->showProfile(row->id);
}

void MainWindow::installService()
{
    // the service turns this copy away whatever is installed: the new one
    // has to be opened, and updates the service if it needs to
    if (m_state && m_state->service.kind == ServiceState::Kind::Replaced) {
        if (!Reopen::now()) {
            auto *box = new QMessageBox(QMessageBox::Warning, windowTitle(),
                                        tr("TunnelDeck could not be opened again. Quit it and open it yourself."),
                                        QMessageBox::Ok, this);
            box->setAttribute(Qt::WA_DeleteOnClose);
            box->open();
        }
        return;
    }
    if (m_installer.isRunning())
        return;
    m_installer.install();
    m_bannerButton->setEnabled(false);
    m_health->setInstallable(ServiceInstaller::isAvailable(), true);
}

void MainWindow::installFinished(const QString &error)
{
    m_bannerButton->setEnabled(true);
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
    // the menu bar comes with the Dock icon
    Platform::showInDock(true);
    Platform::setHelpMenu(m_helpMenu);
    Platform::setWindowsMenu(m_windowMenu);
}

void MainWindow::hideEvent(QHideEvent *event)
{
    QWidget::hideEvent(event);
    m_tick.stop();
    // minimized, or hidden with the app, it is still open
    if (!isVisible())
        Platform::showInDock(false);
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (!leave()) {
        event->ignore();
        return;
    }
    QWidget::closeEvent(event);
}
