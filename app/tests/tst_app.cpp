#include "AppState.h"
#include "CodeDialog.h"
#include "PanelWindow.h"
#include "SamlLogin.h"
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
#include <QSignalSpy>
#include <QTest>
#include <QTreeWidget>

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
        QCOMPARE(depot.routes, 2);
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
        s.markPending({{u"depot"_s, QString()}});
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

    void panelShowsEverything()
    {
        PanelWindow panel;
        auto *tree = panel.findChild<QTreeWidget *>();
        auto *warnings = panel.findChild<QListWidget *>();
        panel.setState(m_state);
        panel.show();
        QCOMPARE(tree->topLevelItemCount(), 7);
        QCOMPARE(tree->topLevelItem(0)->text(0), u"Head Office"_s);
        QVERIFY(tree->topLevelItem(0)->font(0).bold());
        QVERIFY(tree->topLevelItem(1)->text(2).contains(u"utun8"_s));
        QCOMPARE(tree->topLevelItem(2)->text(2), u"Connected (utun9), 2 route(s)"_s);
        QCOMPARE(tree->topLevelItem(3)->text(2), u"Disconnected"_s);
        QCOMPARE(tree->topLevelItem(4)->text(2), u"Failed: the server refused the username or password"_s);
        QCOMPARE(tree->topLevelItem(5)->text(2), u"Waiting for the one-time code…"_s);
        QCOMPARE(tree->topLevelItem(6)->text(0), u"Other FortiGate SSL"_s);
        // the connection's own warning comes with the rest
        QCOMPARE(warnings->count(), 4);
        QVERIFY(warnings->item(3)->text().startsWith(u"Depot: "_s));
        QVERIFY(warnings->isVisible());
        shot(panel.grab(), u"panel"_s);

        // nothing outdated stays on screen
        panel.setFailed();
        QCOMPARE(tree->topLevelItemCount(), 0);
        QVERIFY(!warnings->isVisible());
    }

    void panelConnectsAndDisconnects()
    {
        PanelWindow panel;
        auto *tree = panel.findChild<QTreeWidget *>();
        QPushButton *connectButton = nullptr;
        QPushButton *disconnectButton = nullptr;
        for (auto *b : panel.findChildren<QPushButton *>()) {
            if (b->text() == u"Connect"_s)
                connectButton = b;
            else if (b->text() == u"Disconnect"_s)
                disconnectButton = b;
        }
        QVERIFY(connectButton && disconnectButton);
        panel.setState(m_state);
        QSignalSpy connects(&panel, &PanelWindow::connectRequested);
        QSignalSpy disconnects(&panel, &PanelWindow::disconnectRequested);
        QVERIFY(!connectButton->isEnabled() && !disconnectButton->isEnabled());

        tree->topLevelItem(2)->setSelected(true); // connected
        QVERIFY(!connectButton->isEnabled() && disconnectButton->isEnabled());
        disconnectButton->click();
        QCOMPARE(disconnects.size(), 1);
        QCOMPARE(disconnects[0][0].toString(), u"depot"_s);

        // kept across a refresh
        panel.setState(m_state);
        QCOMPARE(tree->selectedItems().size(), 1);
        QCOMPARE(tree->selectedItems().first()->text(0), u"Depot"_s);

        tree->clearSelection();
        tree->topLevelItem(4)->setSelected(true); // failed
        QVERIFY(connectButton->isEnabled() && disconnectButton->isEnabled());
        QCOMPARE(disconnectButton->text(), u"Dismiss"_s);
        connectButton->click();
        QCOMPARE(connects.size(), 1);
        QCOMPARE(connects[0][0].toString(), u"store"_s);

        tree->clearSelection();
        tree->topLevelItem(5)->setSelected(true); // waiting for a code
        QVERIFY(!connectButton->isEnabled() && disconnectButton->isEnabled());

        tree->clearSelection();
        tree->topLevelItem(3)->setSelected(true); // IPsec
        QVERIFY(connectButton->isEnabled() && !disconnectButton->isEnabled());

        for (int i : {0, 1, 6}) { // Cisco and another, both outside TunnelDeck, unknown
            tree->clearSelection();
            tree->topLevelItem(i)->setSelected(true);
            QVERIFY2(!connectButton->isEnabled() && !disconnectButton->isEnabled(), qPrintable(QString::number(i)));
        }

        AppState pending = m_state;
        pending.markPending({{u"store"_s, QString()}});
        panel.setState(pending);
        QCOMPARE(tree->topLevelItem(4)->text(2), u"Reading the credentials…"_s);
    }

    void panelKeepsItsRows()
    {
        // read every second while something connects: rebuilt rows would be
        // new cells each time for the accessibility of macOS
        PanelWindow panel;
        auto *tree = panel.findChild<QTreeWidget *>();
        auto *warnings = panel.findChild<QListWidget *>();
        panel.setState(m_state);
        tree->topLevelItem(2)->setSelected(true);
        QTreeWidgetItem *depot = tree->topLevelItem(2);
        QListWidgetItem *firstWarning = warnings->item(0);
        QSignalSpy resets(tree->model(), &QAbstractItemModel::modelReset);
        QSignalSpy removed(tree->model(), &QAbstractItemModel::rowsRemoved);
        QSignalSpy inserted(tree->model(), &QAbstractItemModel::rowsInserted);
        QSignalSpy warningsReset(warnings->model(), &QAbstractItemModel::modelReset);

        AppState later = m_state;
        later.profiles[2].routes = 5;
        later.markPending({{u"store"_s, QString()}});
        panel.setState(later);
        QCOMPARE(tree->topLevelItem(2), depot);
        QCOMPARE(depot->text(2), u"Connected (utun9), 5 route(s)"_s);
        QCOMPARE(tree->topLevelItem(4)->text(2), u"Reading the credentials…"_s);
        QVERIFY(depot->isSelected());
        QCOMPARE(warnings->item(0), firstWarning);
        QVERIFY(resets.isEmpty() && removed.isEmpty() && inserted.isEmpty() && warningsReset.isEmpty());

        // one connection less: the list is made again, the selection kept
        later.profiles.removeAt(3);
        later.problems.clear();
        panel.setState(later);
        QCOMPARE(tree->topLevelItemCount(), 6);
        QCOMPARE(tree->selectedItems().size(), 1);
        QCOMPARE(tree->selectedItems().first()->text(0), u"Depot"_s);
        QVERIFY(tree->topLevelItem(0)->font(0).bold());
        QCOMPARE(warnings->count(), 3);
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
        pending.markPending({{u"store"_s, QString()}});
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
        QCOMPARE(PanelWindow::statusText(head), u"Expired: the gateway no longer takes the session: sign in again"_s);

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
        state.markPending({{u"head-office"_s, QString()}});
        tray.setState(state);
        QAction *reading = find(u"Head Office · Reading the credentials"_s);
        QVERIFY(reading && !reading->isEnabled());
        // its window, out of sight, can be brought up
        state.markPending({{u"head-office"_s, SamlLogin::stageText(SamlBrowser::Stage::Approve, {})}});
        QCOMPARE(PanelWindow::statusText(state.profiles[0]), u"Approve the sign-in on your phone"_s);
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
        shot(d->grab(), u"code"_s);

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
    }
};

QTEST_MAIN(TestApp)
#include "tst_app.moc"
