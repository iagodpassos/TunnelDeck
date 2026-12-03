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
        QCOMPARE(m_state.profiles.size(), 3);
        QCOMPARE(m_state.profiles[0].name, u"Head Office"_s);
        QCOMPARE(m_state.profiles[0].id, u"head-office"_s);
        QCOMPARE(m_state.profiles[0].kind, u"cisco"_s);
        QVERIFY(m_state.profiles[0].primary && m_state.profiles[0].external);
        QCOMPARE(m_state.profiles[1].iface, u"utun8"_s);
        QVERIFY(!m_state.profiles[2].external);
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
        QCOMPARE(m_state.othersConnected(), 2);
        QVERIFY(m_state.needsAttention());
        AppState s = m_state;
        s.problems.clear();
        QVERIFY(s.needsAttention());
        s.leftovers.removeFirst(); // only the minor one is left
        QVERIFY(!s.needsAttention());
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
        QCOMPARE(tree->topLevelItemCount(), 4);
        QCOMPARE(tree->topLevelItem(0)->text(0), u"Head Office"_s);
        QVERIFY(tree->topLevelItem(0)->font(0).bold());
        QVERIFY(tree->topLevelItem(1)->text(2).contains(u"utun8"_s));
        QCOMPARE(tree->topLevelItem(2)->text(2), u"Disconnected"_s);
        QCOMPARE(tree->topLevelItem(3)->text(0), u"Other FortiGate SSL"_s);
        QCOMPARE(warnings->count(), 3);
        QVERIFY(warnings->isVisible());
        shot(panel.grab(), u"panel"_s);

        // nothing outdated stays on screen
        panel.setFailed();
        QCOMPARE(tree->topLevelItemCount(), 0);
        QVERIFY(!warnings->isVisible());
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
        QVERIFY(find(u"Lab"_s) && !find(u"Lab"_s)->isChecked());
        QVERIFY(find(u"Other FortiGate SSL"_s));
        QVERIFY(find(u"Warnings: 3"_s));

        QVERIFY(!find(u"Sign In"_s));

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
