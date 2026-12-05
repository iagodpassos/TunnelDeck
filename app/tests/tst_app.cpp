#include "AppState.h"
#include "CodeDialog.h"
#include "ConnectionList.h"
#include "ConnectionPage.h"
#include "Describe.h"
#include "HealthPage.h"
#include "MainWindow.h"
#include "Notices.h"
#include "Notifier.h"
#include "QuickPanel.h"
#include "SamlLogin.h"
#include "ServiceText.h"
#include "Translations.h"
#include "TrayController.h"
#include "TrayIcon.h"

#include <QAction>
#include <QClipboard>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPainter>
#include <QPushButton>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QTest>

using namespace Qt::StringLiterals;

// The fixture is written by the Rust tests, from the code that feeds the app.
class TestApp : public QObject
{
    Q_OBJECT

private:
    AppState m_state;

    // Set TD_SHOTS to a folder to look at what is being tested.
    static void shot(const QPixmap &pixmap, const QString &name)
    {
        const QString dir = qEnvironmentVariable("TD_SHOTS");
        if (!dir.isEmpty())
            QVERIFY(pixmap.save(QDir(dir).filePath(name + u".png"_s)));
    }

    // as it is shown, once laid out
    static void shot(QWidget *widget, const QString &name)
    {
        if (qEnvironmentVariable("TD_SHOTS").isEmpty())
            return;
        for (int i = 0; i < 3; ++i) {
            QCoreApplication::sendPostedEvents();
            QCoreApplication::processEvents();
        }
        shot(widget->grab(), name);
    }

private slots:
    void initTestCase()
    {
        QFile file(QStringLiteral(FIXTURE));
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto state = AppState::fromJson(file.readAll());
        QVERIFY(state);
        m_state = *state;
    }

    void readsTheState()
    {
        QCOMPARE(m_state.service.kind, ServiceState::Kind::Running);
        QCOMPARE(m_state.service.version, u"1.2.3"_s);
        QVERIFY(m_state.service.dev);
        QCOMPARE(m_state.profiles.size(), 6);
        QCOMPARE(m_state.profiles[0].name, u"Head Office"_s);
        QCOMPARE(m_state.profiles[0].id, u"head-office"_s);
        QCOMPARE(m_state.profiles[0].kind, u"cisco"_s);
        QVERIFY(m_state.profiles[0].primary && m_state.profiles[0].external);
        QCOMPARE(m_state.profiles[1].iface, u"utun8"_s);
        const ConnectionRow &depot = m_state.profiles[2];
        QVERIFY(depot.managed && depot.connected() && !depot.busy());
        QCOMPARE(depot.iface, u"utun9"_s);
        QCOMPARE(depot.routes, (QStringList{u"10.50.0.0/16"_s, u"10.60.0.53/32"_s}));
        QCOMPARE(depot.dnsDomains, QStringList{u"corp.example"_s});
        QCOMPARE(depot.since, 1764700000);
        QCOMPARE(depot.offeredRoutes, (QStringList{u"10.50.0.0/16"_s, u"10.70.0.0/16"_s}));
        QCOMPARE(depot.offeredDns, QStringList{u"10.50.0.53"_s});
        QVERIFY(depot.offeredEverything);
        QCOMPARE(depot.dropped, QStringList{u"route-delay"_s});
        QCOMPARE(depot.warnings.size(), 1);
        QVERIFY(!m_state.profiles[3].external && !m_state.profiles[3].managed);
        const ConnectionRow &store = m_state.profiles[4];
        QVERIFY(store.failed() && store.connectable());
        QCOMPARE(store.detail, u"the server refused the username or password"_s);
        const ConnectionRow &yard = m_state.profiles[5];
        QCOMPARE(yard.kind, u"forti"_s);
        QVERIFY(yard.needsCode() && yard.busy() && !yard.connectable());
        QCOMPARE(yard.codeUntil, 1764700120);
        QCOMPARE(m_state.unmatched.size(), 1);
        QCOMPARE(m_state.unmatched[0].stack, u"FortiGate SSL"_s);
        QCOMPARE(m_state.unmatched[0].kind, u"forti"_s);
        QCOMPARE(m_state.leftovers.size(), 2);
        QVERIFY(m_state.leftovers[0].blocking && !m_state.leftovers[1].blocking);
        QCOMPARE(m_state.problems.size(), 1);
    }

    void summarizesTheState()
    {
        // the primary, two more and one of the scripts'
        QCOMPARE(m_state.connectedCount(), 4);
        QVERIFY(m_state.needsAttention());
        QVERIFY(m_state.anyBusy()); // waiting for a code
        AppState s = m_state;
        s.problems.clear();
        QVERIFY(s.needsAttention());
        s.leftovers.removeFirst(); // only the minor one is left
        QVERIFY(s.needsAttention());
        s.profiles.removeLast(); // the one waiting for a code
        QVERIFY(s.needsAttention());
        s.profiles.removeLast(); // the failed connection
        QVERIFY(!s.needsAttention());
        QVERIFY(!s.anyBusy());
        s.markPending({{u"depot"_s, Pending{}}});
        QVERIFY(s.anyBusy() && s.profiles[2].pending);
    }

    void rejectsWhatIsNotAState()
    {
        for (const char *bad : {"", "null", "[]", "{}", "{\"service\": {}}", "{\"profiles\": []}"})
            QVERIFY2(!AppState::fromJson(bad), bad);
        // an unknown service state is not a running service
        const auto s = AppState::fromJson(R"({"service": {"state": "new"}, "profiles": []})");
        QVERIFY(s);
        QCOMPARE(s->service.kind, ServiceState::Kind::Failed);
    }

    void describes()
    {
        const qint64 now = 1764700000 + 3 * 3600 + 12 * 60;
        const ConnectionRow &depot = m_state.profiles[2];
        QCOMPARE(Describe::status(depot), u"Connected on utun9 with 2 route(s)"_s);
        QCOMPARE(Describe::brief(depot, now), u"Connected for 3 h 12 min"_s);
        QCOMPARE(Describe::tone(depot), Theme::Tone::Up);
        QCOMPARE(Describe::status(m_state.profiles[3]), u"Disconnected"_s);
        QCOMPARE(Describe::tone(m_state.profiles[3]), Theme::Tone::Idle);
        QCOMPARE(Describe::status(m_state.profiles[4]), u"Failed: the server refused the username or password"_s);
        QCOMPARE(Describe::tone(m_state.profiles[4]), Theme::Tone::Failed);
        QCOMPARE(Describe::brief(m_state.profiles[5], now), u"Needs a one-time code"_s);
        QCOMPARE(Describe::tone(m_state.profiles[5]), Theme::Tone::Input);
        QCOMPARE(Describe::name(m_state.unmatched[0]), u"Other FortiGate SSL"_s);
        QCOMPARE(Describe::tone(m_state.profiles[0]), Theme::Tone::Up);
        QCOMPARE(Describe::summary(m_state), u"4 connected · 1 waiting for you · 1 failed"_s);
        QCOMPARE(Describe::duration(42), u"42 s"_s);
        QCOMPARE(Describe::duration(42 * 60), u"42 min"_s);
        QCOMPARE(Describe::duration(2 * 86400 + 5 * 3600 + 59), u"2 d 5 h"_s);
        // the word all of them share says nothing
        QCOMPARE(Describe::initials(depot, m_state), u"DE"_s);
        QCOMPARE(Theme::initials(u"Acme North"_s, {u"Acme North"_s, u"Acme South"_s}), u"NO"_s);
        QCOMPARE(Theme::initials(u"Branch & Co"_s, {}), u"BC"_s);
        // the colors of a connection never change
        QCOMPARE(Theme::identity(u"depot"_s), Theme::identity(u"depot"_s));

        AppState waiting = m_state;
        waiting.markPending({{u"head-office"_s, Pending{u"Approve the sign-in on your phone: 42"_s, u"42"_s, true}}});
        const ConnectionRow &head = waiting.profiles[0];
        QCOMPARE(Describe::brief(head, now), u"Approve on your phone: 42"_s);
        QCOMPARE(Describe::tone(head), Theme::Tone::Input);
        QCOMPARE(waiting.waitingForUser(), 2);
    }

    void mainWindowShowsEverything()
    {
        MainWindow window;
        window.resize(1000, 700);
        window.setState(m_state);
        window.show();
        ConnectionList *list = window.list();
        // three headings, six profiles, one outside
        QCOMPARE(list->count(), 10);
        QVERIFY(list->item(0)->data(ConnectionList::HeadingRole).toBool());
        QCOMPARE(list->item(1)->text(), u"Head Office"_s);
        QCOMPARE(list->item(9)->text(), u"Other FortiGate SSL"_s);
        // the primary is shown first
        QCOMPARE(list->selectedKey(), u"head-office"_s);
        QCOMPARE(window.page()->row().id, u"head-office"_s);

        window.showConnection(u"depot"_s);
        QCOMPARE(window.page()->row().id, u"depot"_s);
        QCOMPARE(list->selectedKey(), u"depot"_s);
        shot(&window, u"window-depot"_s);
        window.page()->showTab(ConnectionPage::Routes);
        shot(&window, u"window-depot-routes"_s);
        window.page()->showTab(ConnectionPage::Overview);

        // the search keeps only what matches, headings included
        auto *search = window.findChild<QLineEdit *>();
        QTest::keyClicks(search, u"yar"_s);
        int shown = 0;
        for (int i = 0; i < list->count(); ++i)
            shown += list->item(i)->isHidden() ? 0 : 1;
        QCOMPARE(shown, 2);
        search->clear();

        window.showConnection(u"yard"_s);
        shot(&window, u"window-yard"_s);
        window.showConnection(u"store"_s);
        shot(&window, u"window-store"_s);

        window.showHealth();
        QVERIFY(window.showsHealth());
        QVERIFY(list->selectedKey().isEmpty());
        // the problem, two leftovers and the connection's own warning
        QCOMPARE(window.health()->items().size(), 4);
        QVERIFY(window.health()->items().at(3).second.startsWith(u"Depot: "_s));
        shot(&window, u"window-health"_s);

        // nothing outdated stays on screen
        window.setFailed();
        QCOMPARE(list->count(), 0);
        QVERIFY(window.health()->items().isEmpty());
    }

    void mainWindowActs()
    {
        MainWindow window;
        window.setState(m_state);
        QSignalSpy connects(&window, &MainWindow::connectRequested);
        QSignalSpy disconnects(&window, &MainWindow::disconnectRequested);
        QSignalSpy codes(&window, &MainWindow::codeRequested);
        const auto button = [&window](const QString &text) -> QPushButton * {
            for (auto *b : window.page()->findChildren<QPushButton *>()) {
                if (b->text() == text && !b->isHidden())
                    return b;
            }
            return nullptr;
        };

        // outside TunnelDeck: nothing to do
        QVERIFY(!button(u"Connect"_s) && !button(u"Disconnect"_s));

        window.showConnection(u"depot"_s);
        button(u"Disconnect"_s)->click();
        QCOMPARE(disconnects.size(), 1);
        QCOMPARE(disconnects[0][0].toString(), u"depot"_s);

        window.showConnection(u"store"_s);
        QVERIFY(!button(u"Connect"_s));
        button(u"Connect Again"_s)->click();
        QCOMPARE(connects.size(), 1);
        QCOMPARE(connects[0][0].toString(), u"store"_s);
        button(u"Dismiss"_s)->click();
        QCOMPARE(disconnects.size(), 2);

        window.showConnection(u"yard"_s);
        button(u"Enter Code"_s)->click();
        QCOMPARE(codes.size(), 1);
        QCOMPARE(codes[0][0].toString(), u"yard"_s);
        QVERIFY(button(u"Disconnect"_s));

        window.showConnection(u"lab"_s);
        button(u"Connect"_s)->click();
        QCOMPARE(connects.size(), 2);
        QCOMPARE(connects[1][0].toString(), u"lab"_s);

        AppState pending = m_state;
        pending.markPending({{u"lab"_s, Pending{}}});
        window.setState(pending);
        QVERIFY(!button(u"Connect"_s));
        QCOMPARE(window.list()->item(5)->data(ConnectionList::BriefRole).toString(), u"Reading the credentials…"_s);
    }

    void mainWindowKeepsItsRows()
    {
        // read every second while something connects: rebuilt rows would be
        // new cells each time for the accessibility of macOS
        MainWindow window;
        window.setState(m_state);
        window.showConnection(u"depot"_s);
        ConnectionList *list = window.list();
        QListWidgetItem *depot = list->item(4);
        QSignalSpy resets(list->model(), &QAbstractItemModel::modelReset);
        QSignalSpy removed(list->model(), &QAbstractItemModel::rowsRemoved);
        QSignalSpy inserted(list->model(), &QAbstractItemModel::rowsInserted);

        AppState later = m_state;
        later.profiles[2].routes.append(u"10.80.0.0/16"_s);
        later.markPending({{u"store"_s, Pending{}}});
        window.setState(later);
        QCOMPARE(list->item(4), depot);
        QVERIFY(depot->isSelected());
        QCOMPARE(list->item(6)->data(ConnectionList::BriefRole).toString(), u"Reading the credentials…"_s);
        QVERIFY(resets.isEmpty() && removed.isEmpty() && inserted.isEmpty());

        // one connection less: the list is made again, the selection kept
        later.profiles.removeAt(3);
        window.setState(later);
        QCOMPARE(list->count(), 9);
        QCOMPARE(list->selectedKey(), u"depot"_s);
        QCOMPARE(window.page()->row().id, u"depot"_s);
    }

    void quickPanel()
    {
        QuickPanel panel;
        panel.setState(m_state);
        panel.show();
        ConnectionTile *head = panel.primaryTile();
        QVERIFY(head->isVisible());
        QCOMPARE(head->row().id, u"head-office"_s);
        // the rest, what waits for the user first, then the one outside
        const auto &tiles = panel.tiles();
        QCOMPARE(tiles.size(), 6);
        QCOMPARE(tiles[0]->row().id, u"yard"_s);
        QCOMPARE(Describe::name(tiles[5]->row()), u"Other FortiGate SSL"_s);
        QVERIFY(tiles[5]->row().id.isEmpty());
        shot(&panel, u"quick-panel"_s);

        QSignalSpy connects(&panel, &QuickPanel::connectRequested);
        QSignalSpy disconnects(&panel, &QuickPanel::disconnectRequested);
        QSignalSpy codes(&panel, &QuickPanel::codeRequested);
        QSignalSpy opened(&panel, &QuickPanel::openRequested);
        const auto tile = [&tiles](const QString &id) {
            for (ConnectionTile *t : tiles) {
                if (t->row().id == id)
                    return t;
            }
            return static_cast<ConnectionTile *>(nullptr);
        };

        // up: the switch is on, and turns it off
        QVERIFY(tile(u"depot"_s)->toggle()->isChecked());
        tile(u"depot"_s)->toggle()->click();
        QCOMPARE(disconnects.size(), 1);
        QCOMPARE(disconnects[0][0].toString(), u"depot"_s);
        // down: on
        QVERIFY(!tile(u"lab"_s)->toggle()->isChecked());
        tile(u"lab"_s)->toggle()->click();
        QCOMPARE(connects.size(), 1);
        QCOMPARE(connects[0][0].toString(), u"lab"_s);
        // failed: tried again
        QVERIFY(tile(u"store"_s)->toggle()->isHidden() && !tile(u"store"_s)->retry()->isHidden());
        tile(u"store"_s)->retry()->click();
        QCOMPARE(connects.size(), 2);
        // waiting for a code: its window
        QCOMPARE(tile(u"yard"_s)->action()->text(), u"Enter Code"_s);
        tile(u"yard"_s)->action()->click();
        QCOMPARE(codes.size(), 1);
        QCOMPARE(codes[0][0].toString(), u"yard"_s);
        // the tile itself opens the window there
        panel.show();
        emit tile(u"depot"_s)->clicked();
        QCOMPARE(opened.size(), 1);
        QCOMPARE(opened[0][0].toString(), u"depot"_s);
        // outside TunnelDeck: only shown
        QVERIFY(head->toggle()->isHidden());

        // a sign-in waiting for a number
        AppState approve = m_state;
        approve.profiles[0].external = false;
        approve.markPending({{u"head-office"_s, Pending{u"Approve the sign-in on your phone: 42"_s, u"42"_s, true}}});
        panel.setState(approve);
        panel.show();
        QVERIFY(head->toggle()->isVisible() && head->toggle()->isChecked() && !head->toggle()->isEnabled());
        bool number = false;
        for (auto *l : head->findChildren<QLabel *>())
            number |= l->isVisible() && l->text() == u"42"_s;
        QVERIFY(number);
        shot(&panel, u"quick-panel-approve"_s);

        panel.setFailed();
        QVERIFY(head->isHidden());
    }

    void trayMenu()
    {
        TrayController tray;
        const auto find = [&tray](const QString &text) -> QAction * {
            for (QAction *a : tray.menu().actions()) {
                if (a->text().startsWith(text))
                    return a;
            }
            return nullptr;
        };
        QVERIFY(find(u"Reading"_s));
        QVERIFY(find(u"Quit"_s));

        tray.setState(m_state);
        QVERIFY(!find(u"Reading"_s));
        QCOMPARE(tray.menu().actions().first()->text(), u"Head Office"_s);
        QVERIFY(tray.menu().actions().at(1)->isSeparator());
        QAction *branch = find(u"Branch && Co (utun8)"_s);
        QVERIFY(branch && branch->isChecked() && !branch->isEnabled());
        // IPsec, not connected: TunnelDeck connects it
        QVERIFY(find(u"Lab"_s) && !find(u"Lab"_s)->isChecked() && find(u"Lab"_s)->isEnabled());
        QAction *depot = find(u"Depot (utun9)"_s);
        QVERIFY(depot && depot->isChecked() && depot->isEnabled());
        QAction *store = find(u"Store · Failed"_s);
        QVERIFY(store && !store->isChecked() && store->isEnabled());
        QSignalSpy connects(&tray, &TrayController::connectRequested);
        QSignalSpy disconnects(&tray, &TrayController::disconnectRequested);
        depot->trigger();
        store->trigger();
        QCOMPARE(disconnects.size(), 1);
        QCOMPARE(disconnects[0][0].toString(), u"depot"_s);
        QCOMPARE(connects.size(), 1);
        QCOMPARE(connects[0][0].toString(), u"store"_s);
        QAction *yard = find(u"Yard · Waiting for the one-time code"_s);
        QVERIFY(yard && !yard->isChecked() && yard->isEnabled());
        QSignalSpy codes(&tray, &TrayController::codeRequested);
        yard->trigger();
        QCOMPARE(codes.size(), 1);
        QCOMPARE(codes[0][0].toString(), u"yard"_s);
        QCOMPARE(connects.size() + disconnects.size(), 2);
        QVERIFY(find(u"Other FortiGate SSL"_s));
        QVERIFY(find(u"Warnings: 3"_s));

        QVERIFY(!find(u"Sign In"_s));

        AppState pending = m_state;
        pending.markPending({{u"store"_s, Pending{}}});
        tray.setState(pending);
        QAction *waiting = find(u"Store · Reading the credentials"_s);
        QVERIFY(waiting && !waiting->isEnabled());

        tray.setFailed();
        QVERIFY(find(u"The state could not be read"_s));
        QVERIFY(!find(u"Lab"_s));
    }

    void signsInToCisco()
    {
        // the Cisco profile, once disconnected, and expired
        AppState state = m_state;
        ConnectionRow &head = state.profiles[0];
        head.external = false;
        QVERIFY(head.connectable());
        head.managed = true;
        head.session = u"expired"_s;
        head.detail = u"the gateway no longer takes the session: sign in again"_s;
        QVERIFY(head.failed() && head.expired() && head.connectable() && !head.busy());
        QCOMPARE(Describe::status(head), u"Expired: the gateway no longer takes the session: sign in again"_s);

        TrayController tray;
        const auto find = [&tray](const QString &text) -> QAction * {
            for (QAction *a : tray.menu().actions()) {
                if (a->text().startsWith(text))
                    return a;
            }
            return nullptr;
        };
        tray.setState(state);
        QAction *expired = find(u"Head Office · Expired"_s);
        QVERIFY(expired && expired->isEnabled());
        QSignalSpy connects(&tray, &TrayController::connectRequested);
        expired->trigger();
        QCOMPARE(connects.size(), 1);

        // reading the credentials: nothing to show yet
        state.markPending({{u"head-office"_s, Pending{}}});
        tray.setState(state);
        QAction *reading = find(u"Head Office · Reading the credentials"_s);
        QVERIFY(reading && !reading->isEnabled());
        // its window, out of sight, can be brought up
        state.markPending({{u"head-office"_s, Pending{SamlLogin::stageText(SamlBrowser::Stage::Approve, {}), {}, true}}});
        QCOMPARE(Describe::status(state.profiles[0]), u"Approve the sign-in on your phone"_s);
        tray.setState(state);
        QAction *approve = find(u"Head Office · Approve the sign-in on your phone"_s);
        QVERIFY(approve && approve->isEnabled());
        QSignalSpy shown(&tray, &TrayController::signInRequested);
        approve->trigger();
        QCOMPARE(shown.size(), 1);
        QCOMPARE(shown[0][0].toString(), u"head-office"_s);
        QCOMPARE(connects.size(), 1);
        QCOMPARE(SamlLogin::stageText(SamlBrowser::Stage::Approve, u"42"_s), u"Approve the sign-in on your phone: 42"_s);
    }

    void codeDialog()
    {
        QCOMPARE(CodeDialog::clean(u" 123 456\n"_s), u"123456"_s);
        QCOMPARE(CodeDialog::clean(u"12-34"_s), u"1234"_s);
        QVERIFY(CodeDialog::acceptable(u"AB12cd"_s));
        for (const QString &bad : {u"123"_s, u"12345678901234567"_s, u"ação1"_s, u"12 34"_s})
            QVERIFY2(!CodeDialog::acceptable(bad), qPrintable(bad));

        const qint64 now = QDateTime::currentSecsSinceEpoch();
        AppState state = m_state;
        state.profiles[5].codeUntil = now + 120;
        CodePrompts prompts;
        QSignalSpy answered(&prompts, &CodePrompts::answered);
        QSignalSpy cancelled(&prompts, &CodePrompts::cancelled);
        prompts.setState(state);
        QPointer<CodeDialog> d = prompts.dialog(u"yard"_s);
        QVERIFY(d && d->isVisible());
        QVERIFY(!prompts.dialog(u"store"_s));
        auto *code = d->findChild<QLineEdit *>();
        QPushButton *send = nullptr;
        QPushButton *paste = nullptr;
        for (auto *b : d->findChildren<QPushButton *>()) {
            if (b->text() == u"Send"_s)
                send = b;
            else if (b->text() == u"Paste"_s)
                paste = b;
        }
        QVERIFY(code && send && paste);
        bool counting = false;
        for (auto *l : d->findChildren<QLabel *>())
            counting |= l->text().endsWith(u"second(s) left"_s);
        QVERIFY(counting);
        shot(d.data(), u"code"_s);

        // only letters and digits get in
        QTest::keyClicks(code, u"12 3"_s);
        QCOMPARE(code->text(), u"123"_s);
        QVERIFY(!send->isEnabled());
        QTest::keyClicks(code, u"4"_s);
        QVERIFY(send->isEnabled());
        send->click();
        QCOMPARE(answered.size(), 1);
        QCOMPARE(answered[0][1].toString(), u"1234"_s);
        QVERIFY(!send->isEnabled());
        // once sent, closing gives nothing up
        d->reject();
        QCOMPARE(cancelled.size(), 0);

        // the gateway asks again: a new window
        state.profiles[5].codeUntil = now + 200;
        prompts.setState(state);
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        QVERIFY(!d);
        d = prompts.dialog(u"yard"_s);
        QVERIFY(d && d->until() == now + 200);
        // the same request keeps its window
        prompts.setState(state);
        QCOMPARE(prompts.dialog(u"yard"_s), d.data());

        // a pasted code is sent at once, without its spaces
        QGuiApplication::clipboard()->setText(u" 654 321 "_s);
        for (auto *b : d->findChildren<QPushButton *>()) {
            if (b->text() == u"Paste"_s)
                b->click();
        }
        QCOMPARE(answered.size(), 2);
        QCOMPARE(answered[1][1].toString(), u"654321"_s);

        // closing an unanswered one gives the connection up
        state.profiles[5].codeUntil = now + 300;
        prompts.setState(state);
        prompts.dialog(u"yard"_s)->reject();
        QCOMPARE(cancelled.size(), 1);
        QCOMPARE(cancelled[0][0].toString(), u"yard"_s);

        // past the code, the window goes, without giving anything up
        state.profiles[5].codeUntil = now + 400;
        prompts.setState(state);
        d = prompts.dialog(u"yard"_s);
        prompts.setState(AppState{});
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        QVERIFY(!d);
        QCOMPARE(cancelled.size(), 1);

        // too late
        state.profiles[5].codeUntil = now - 1;
        prompts.setState(state);
        d = prompts.dialog(u"yard"_s);
        QVERIFY(d);
        QVERIFY(!d->findChild<QLineEdit *>()->isEnabled());
    }

    void icons()
    {
        const auto image = [](TrayIcon::Kind kind, int others) {
            const QIcon icon = TrayIcon::make(kind, others);
            const QPixmap pixmap = icon.pixmap(icon.availableSizes().constFirst(), 3.0);
            QPixmap onWhite(pixmap.size());
            onWhite.fill(Qt::white);
            QPainter(&onWhite).drawPixmap(onWhite.rect(), pixmap);
            shot(onWhite, u"icon-%1-%2"_s.arg(int(kind)).arg(others));
            return pixmap.toImage();
        };
        const QImage idle = image(TrayIcon::Kind::Idle, 0);
        const QImage connected = image(TrayIcon::Kind::Connected, 0);
        const QImage attention = image(TrayIcon::Kind::Attention, 0);
        const QImage counted = image(TrayIcon::Kind::Connected, 2);
        QVERIFY(idle != connected);
        QVERIFY(connected != attention);
        QVERIFY(counted.width() > connected.width());
        QVERIFY(TrayIcon::make(TrayIcon::Kind::Idle).isMask());
        // the animated ones change from frame to frame
        const auto frame = [](TrayIcon::Kind kind, int n) {
            const QIcon icon = TrayIcon::make(kind, 0, n);
            return icon.pixmap(icon.availableSizes().constFirst(), 2.0).toImage();
        };
        QCOMPARE(TrayIcon::frames(TrayIcon::Kind::Busy), TrayIcon::BusyFrames);
        QVERIFY(frame(TrayIcon::Kind::Busy, 0) != frame(TrayIcon::Kind::Busy, 4));
        QVERIFY(frame(TrayIcon::Kind::Input, 0) != frame(TrayIcon::Kind::Input, 1));
        QVERIFY(frame(TrayIcon::Kind::Input, 0) != connected);
        for (int n : {0, 3, 7})
            shot(QPixmap::fromImage(frame(TrayIcon::Kind::Busy, n)), u"icon-busy-%1"_s.arg(n));

        // what needs the user wins over the rest
        using K = TrayIcon::Kind;
        QCOMPARE(TrayController::kindOf(std::nullopt), K::Attention);
        QCOMPARE(TrayController::kindOf(m_state), K::Input);
        AppState s = m_state;
        s.profiles.removeLast();
        QCOMPARE(TrayController::kindOf(s), K::Attention);
        s.profiles.removeLast();
        s.problems.clear();
        s.leftovers.clear();
        QCOMPARE(TrayController::kindOf(s), K::Connected);
        s.markPending({{u"lab"_s, Pending{}}});
        QCOMPARE(TrayController::kindOf(s), K::Busy);
        AppState none;
        none.profiles = {m_state.profiles[3]};
        QCOMPARE(TrayController::kindOf(none), K::Idle);
    }

    void notices()
    {
        Notices notices;
        // what was there at start is not news
        QVERIFY(notices.update(m_state).posted.isEmpty());
        QVERIFY(notices.update(m_state).posted.isEmpty());

        AppState s = m_state;
        // the code went in: its notice goes; the connection then failed
        s.profiles[5].session = u"failed"_s;
        s.profiles[5].detail = u"the gateway refused the username, password or code"_s;
        auto changes = notices.update(s);
        QCOMPARE(changes.withdrawn, QStringList{u"code-yard"_s});
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].id, u"state-yard"_s);
        QCOMPARE(changes.posted[0].title, u"Yard could not connect"_s);
        QCOMPARE(changes.posted[0].body, u"the gateway refused the username, password or code"_s);
        QCOMPARE(changes.posted[0].key, u"yard"_s);

        // up, then down for a while, then back
        s.profiles[2].session = u"reconnecting"_s;
        changes = notices.update(s);
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].title, u"Depot lost its connection"_s);
        s.profiles[2].session = u"connected"_s;
        changes = notices.update(s);
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].title, u"Depot is connected again"_s);
        QCOMPARE(changes.posted[0].body, u"Back on utun9."_s);
        QVERIFY(notices.update(s).posted.isEmpty());

        // a sign-in that waits for a number, then a code
        s.markPending({{u"lab"_s, Pending{u"Approve the sign-in on your phone: 42"_s, u"42"_s, true}}});
        changes = notices.update(s);
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].id, u"signin-lab"_s);
        QCOMPARE(changes.posted[0].body, u"Type 42 in your authenticator app."_s);
        s.markPending({});
        s.profiles[3].managed = true;
        s.profiles[3].session = u"needs_code"_s;
        s.profiles[3].codeUntil = QDateTime::currentSecsSinceEpoch() + 60;
        changes = notices.update(s);
        QCOMPARE(changes.withdrawn, QStringList{u"signin-lab"_s});
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].action, Notice::Action::Code);

        // let go by the user: its notices go too
        s.profiles[5].managed = false;
        s.profiles[5].session.clear();
        changes = notices.update(s);
        QVERIFY(changes.withdrawn.contains(u"state-yard"_s));
        QVERIFY(changes.posted.isEmpty());

        // a plain binary has no notification center: the tray icon shows it
        Notifier notifier;
        QSignalSpy fallback(&notifier, &Notifier::fallback);
        QSignalSpy clicked(&notifier, &Notifier::clicked);
        notifier.post({u"state-depot"_s, u"Depot went down"_s, u"x"_s, u"depot"_s, u"depot"_s, Notice::Action::Open});
        QCOMPARE(fallback.size(), 1);
        notifier.fallbackClicked();
        QCOMPARE(clicked.size(), 1);
        QCOMPARE(clicked[0][0].toString(), u"depot"_s);
    }

    void darkLooks()
    {
        // what the eye checks: TD_SHOTS
        const QPalette light = QApplication::palette();
        const auto restore = qScopeGuard([&light] { QApplication::setPalette(light); });
        QPalette dark = light;
        dark.setColor(QPalette::Window, QColor(0x1f1f22));
        dark.setColor(QPalette::WindowText, QColor(0xf5f5f7));
        dark.setColor(QPalette::Base, QColor(0x2a2a2e));
        dark.setColor(QPalette::Text, QColor(0xf5f5f7));
        dark.setColor(QPalette::Button, QColor(0x2a2a2e));
        dark.setColor(QPalette::ButtonText, QColor(0xf5f5f7));
        QApplication::setPalette(dark);

        MainWindow window;
        window.resize(1000, 700);
        window.setState(m_state);
        window.show();
        QVERIFY(Theme::isDark(&window));
        window.showConnection(u"depot"_s);
        shot(&window, u"dark-window-depot"_s);
        window.showConnection(u"yard"_s);
        shot(&window, u"dark-window-yard"_s);
        window.showHealth();
        shot(&window, u"dark-window-health"_s);

        QuickPanel panel;
        panel.setState(m_state);
        panel.show();
        QVERIFY(Theme::isDark(&panel));
        shot(&panel, u"dark-quick-panel"_s);

        AppState state = m_state;
        state.profiles[5].codeUntil = QDateTime::currentSecsSinceEpoch() + 45;
        CodePrompts prompts;
        prompts.setState(state);
        QVERIFY(prompts.dialog(u"yard"_s));
        shot(prompts.dialog(u"yard"_s), u"dark-code"_s);
    }

    void speaksPortuguese()
    {
        QVERIFY(Translations::install(QLocale(QLocale::Portuguese, QLocale::Brazil)));
        const auto english = qScopeGuard([] { Translations::uninstall(); });
        QCOMPARE(Describe::status(m_state.profiles[2]), u"Conectada em utun9 com 2 rotas"_s);
        QCOMPARE(Describe::summary(m_state), u"4 conectadas · 1 aguardando você · 1 com falha"_s);
        QCOMPARE(Describe::duration(3 * 3600 + 12 * 60), u"3 h 12 min"_s);
        // what the service says, with what it fills in
        QCOMPARE(ServiceText::translate(u"the server refused the username or password"_s),
                 u"o servidor recusou o usuário ou a senha"_s);
        QCOMPARE(ServiceText::translate(u"a resolver is bound to utun9, which is gone"_s),
                 u"um resolvedor está ligado a utun9, que não existe mais"_s);
        QCOMPARE(ServiceText::translate(u"openvpn stopped: openvpn was killed"_s), u"o openvpn parou: o openvpn foi encerrado à força"_s);
        QCOMPARE(ServiceText::translate(u"cannot start openvpn: No such file"_s), u"não foi possível iniciar o openvpn: No such file"_s);
        QCOMPARE(ServiceText::translate(u"something new"_s), u"something new"_s);
        QCOMPARE(ServiceText::step(u"GET_CONFIG"_s), u"recebendo as configurações"_s);
        // read in Portuguese from the start
        QFile file(QStringLiteral(FIXTURE));
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto state = AppState::fromJson(file.readAll());
        QVERIFY(state);
        QCOMPARE(Describe::status(state->profiles[4]), u"Falhou: o servidor recusou o usuário ou a senha"_s);
        QCOMPARE(state->leftovers[0].text, u"um resolvedor está ligado a utun9, que não existe mais"_s);
        QCOMPARE(state->profiles[2].warnings[0], u"nenhum servidor DNS para os domínios do túnel: os nomes deles não vão resolver"_s);
        // Qt's own words too
        QCOMPARE(QCoreApplication::translate("QPlatformTheme", "Cancel"), u"Cancelar"_s);

        MainWindow window;
        window.resize(1000, 700);
        window.setState(*state);
        window.show();
        window.showConnection(u"depot"_s);
        QCOMPARE(window.list()->item(0)->text(), u"Principal"_s);
        shot(&window, u"pt-window-depot"_s);
        window.showConnection(u"store"_s);
        shot(&window, u"pt-window-store"_s);
        QuickPanel panel;
        panel.setState(*state);
        panel.show();
        shot(&panel, u"pt-quick-panel"_s);

        // English has its plurals
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        QCOMPARE(Describe::status(m_state.profiles[2]), u"Connected on utun9 with 2 routes"_s);
        QCOMPARE(QCoreApplication::translate("CodeDialog", "%n second(s) left", nullptr, 1), u"1 second left"_s);
    }
};

QTEST_MAIN(TestApp)
#include "tst_app.moc"
