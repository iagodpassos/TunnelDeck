#include "AppState.h"
#include "PanelWindow.h"
#include "TrayController.h"
#include "TrayIcon.h"

#include <QAction>
#include <QDir>
#include <QFile>
#include <QLabel>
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
        QCOMPARE(m_state.profiles.size(), 5);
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
        QCOMPARE(m_state.unmatched.size(), 1);
        QCOMPARE(m_state.unmatched[0].stack, u"FortiGate SSL"_s);
        QCOMPARE(m_state.unmatched[0].kind, u"forti"_s);
        QCOMPARE(m_state.leftovers.size(), 2);
        QVERIFY(m_state.leftovers[0].blocking && !m_state.leftovers[1].blocking);
        QCOMPARE(m_state.problems.size(), 1);
    }

    void summarizesTheState()
    {
        QVERIFY(m_state.primaryConnected());
        QCOMPARE(m_state.othersConnected(), 3);
        QVERIFY(m_state.needsAttention());
        QVERIFY(!m_state.anyBusy());
        AppState s = m_state;
        s.problems.clear();
        QVERIFY(s.needsAttention());
        s.leftovers.removeFirst(); // only the minor one is left
        QVERIFY(s.needsAttention());
        s.profiles.removeLast(); // the failed connection
        QVERIFY(!s.needsAttention());
        s.markPending({u"depot"_s});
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
        QCOMPARE(tree->topLevelItemCount(), 6);
        QCOMPARE(tree->topLevelItem(0)->text(0), u"Head Office"_s);
        QVERIFY(tree->topLevelItem(0)->font(0).bold());
        QVERIFY(tree->topLevelItem(1)->text(2).contains(u"utun8"_s));
        QCOMPARE(tree->topLevelItem(2)->text(2), u"Connected (utun9), 2 route(s)"_s);
        QCOMPARE(tree->topLevelItem(3)->text(2), u"Disconnected"_s);
        QCOMPARE(tree->topLevelItem(4)->text(2), u"Failed: the server refused the username or password"_s);
        QCOMPARE(tree->topLevelItem(5)->text(0), u"Other FortiGate SSL"_s);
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

        for (int i : {1, 3, 5}) { // outside TunnelDeck, IPsec, unknown
            tree->clearSelection();
            tree->topLevelItem(i)->setSelected(true);
            QVERIFY2(!connectButton->isEnabled() && !disconnectButton->isEnabled(), qPrintable(QString::number(i)));
        }

        AppState pending = m_state;
        pending.markPending({u"store"_s});
        panel.setState(pending);
        QCOMPARE(tree->topLevelItem(4)->text(2), u"Reading the credentials…"_s);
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
        QVERIFY(find(u"Lab"_s) && !find(u"Lab"_s)->isChecked() && !find(u"Lab"_s)->isEnabled());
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
        QVERIFY(find(u"Other FortiGate SSL"_s));
        QVERIFY(find(u"Warnings: 3"_s));

        QVERIFY(!find(u"Sign In"_s));

        AppState pending = m_state;
        pending.markPending({u"store"_s});
        tray.setState(pending);
        QAction *waiting = find(u"Store · Reading the credentials"_s);
        QVERIFY(waiting && !waiting->isEnabled());

        tray.setFailed();
        QVERIFY(find(u"The state could not be read"_s));
        QVERIFY(!find(u"Lab"_s));
    }

    void trayOffersTheSignIn()
    {
        TrayController tray;
        tray.setSignInAvailable(true);
        tray.setState(m_state);
        QAction *signIn = nullptr;
        for (QAction *a : tray.menu().actions()) {
            if (a->text().startsWith(u"Sign In"_s)) {
                QVERIFY2(!signIn, "only the Cisco profile can sign in");
                signIn = a;
            }
        }
        QVERIFY(signIn);
        QCOMPARE(signIn->text(), u"Sign In to Head Office and Save the Session…"_s);
        QSignalSpy requested(&tray, &TrayController::signInRequested);
        signIn->trigger();
        QCOMPARE(requested.size(), 1);
        QCOMPARE(requested[0][0].toString(), u"head-office"_s);

        tray.setSignInBusy(true);
        for (QAction *a : tray.menu().actions()) {
            if (a->text().startsWith(u"Sign In"_s))
                QVERIFY(!a->isEnabled());
        }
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
