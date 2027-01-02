#include "AppLink.h"
#include "AppState.h"
#include "CodeEntry.h"
#include "ConnectionList.h"
#include "ConnectionPage.h"
#include "Describe.h"
#include "HealthPage.h"
#include "HistoryPage.h"
#include "KeepUpEditor.h"
#include "MainWindow.h"
#include "Notices.h"
#include "Notifier.h"
#include "Platform.h"
#include "Preferences.h"
#include "ProfileForm.h"
#include "QuickPanel.h"
#include "Reopen.h"
#include "SamlLogin.h"
#include "ServiceText.h"
#include "SettingsStore.h"
#include "SetupAssistant.h"
#include "TrustPrompt.h"
#include "StarPrompt.h"
#include "UpdateCheck.h"
#include "SettingsPage.h"
#include "Translations.h"
#include "TrayController.h"
#include "TrayIcon.h"
#include "VaultPrompt.h"
#include "ui/Widgets.h"

#include <QAction>
#include <QApplication>
#include <QBuffer>
#include <QClipboard>
#include <QDateTime>
#include <QDeadlineTimer>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QRegularExpression>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QScopeGuard>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalSpy>
#include <QSettings>
#include <QStandardPaths>
#include <QSvgRenderer>
#include <QTemporaryDir>
#include <QtEndian>

#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <QTest>
#include <QTimeEdit>
#include <QTimeZone>

#ifdef Q_OS_LINUX
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#endif

#include <array>
#include <memory>
#include <optional>

using namespace Qt::StringLiterals;

// Stands in for profiles.json: answers from the fixture the Rust tests
// write, and keeps what it is given.
class FakeStore : public SettingsStore
{
public:
    QJsonObject data;
    // what the next save answers, when it refuses
    QJsonObject refusal;
    QList<std::pair<QJsonObject, QString>> puts;
    QStringList removed;
    QList<QJsonObject> settings;
    QList<std::pair<int, QJsonObject>> checks;
    int toolReads = 0;
    struct SecretsPut
    {
        int token;
        QString id;
        QJsonObject secrets;
    };
    QList<SecretsPut> secretPuts;
    struct VaultCall
    {
        int token;
        VaultAction action;
        QString password;
    };
    QList<VaultCall> vaultCalls;

    static QJsonObject fixture(const QString &part)
    {
        QFile file(QStringLiteral(SETTINGS_FIXTURE));
        if (!file.open(QIODevice::ReadOnly))
            return {};
        return QJsonDocument::fromJson(file.readAll()).object()[part].toObject();
    }

    QJsonObject load() override { return data; }

    QJsonObject putProfile(const QJsonObject &profile, const QString &replacing) override
    {
        // what the real one cannot even read as a profile
        for (const QString &needed : {u"id"_s, u"name"_s, u"stack"_s, u"credential"_s}) {
            if (!profile.contains(needed))
                return {{u"ok"_s, false}, {u"error"_s, u"missing field `%1`"_s.arg(needed)}};
        }
        puts.append({profile, replacing});
        if (!refusal.isEmpty())
            return std::exchange(refusal, {});
        // as the library does: in place, or added with an id; one primary
        QJsonObject saved = profile;
        const QString id = replacing.isEmpty() ? profile[u"name"_s].toString().toLower().replace(u' ', u'-')
                                               : replacing;
        saved[u"id"_s] = id;
        QJsonArray profiles = data[u"profiles"_s].toArray();
        bool found = false;
        for (qsizetype i = 0; i < profiles.size(); ++i) {
            QJsonObject p = profiles[i].toObject();
            if (p[u"id"_s].toString() == id) {
                p = saved;
                found = true;
            } else if (saved[u"primary"_s].toBool()) {
                p.remove(u"primary"_s);
            }
            profiles[i] = p;
        }
        if (!found)
            profiles.append(saved);
        data[u"profiles"_s] = profiles;
        emit changed();
        return {{u"ok"_s, true}, {u"id"_s, id}};
    }

    QJsonObject removeProfile(const QString &id) override
    {
        removed.append(id);
        QJsonArray profiles;
        for (const QJsonValue &p : data[u"profiles"_s].toArray()) {
            if (p[u"id"_s].toString() != id)
                profiles.append(p);
        }
        data[u"profiles"_s] = profiles;
        emit changed();
        return {{u"ok"_s, true}};
    }

    QJsonObject putSettings(const QJsonObject &s) override
    {
        settings.append(s);
        if (!refusal.isEmpty())
            return std::exchange(refusal, {});
        data[u"settings"_s] = s;
        if (s.contains(u"onepassword"_s))
            data[u"onepassword_on"_s] = s[u"onepassword"_s];
        emit changed();
        return {{u"ok"_s, true}};
    }

    struct HistoryRead
    {
        int token;
        qint64 from;
        qint64 to;
    };
    QList<HistoryRead> historyReads;
    QList<std::pair<std::optional<bool>, std::optional<int>>> historySets;
    int historyClears = 0;

    // the service's, never asked by a test
    void readHistory(int token, qint64 from, qint64 to) override { historyReads.append({token, from, to}); }
    void setHistory(std::optional<bool> enabled, std::optional<int> keepMonths) override
    {
        historySets.append({enabled, keepMonths});
    }
    void clearHistory() override { ++historyClears; }

    // what a configuration read gives, and the files asked to be kept
    QJsonObject inspection;
    QStringList adopted;
    QJsonObject inspectOvpn(const QString &) override { return inspection; }
    QJsonObject adoptOvpn(const QString &path) override
    {
        adopted.append(path);
        return {{u"ok"_s, true}, {u"path"_s, u"/kept/0a1b.ovpn"_s}};
    }

    // configurations asked to be stored in an item: answered by the test
    struct OvpnStore
    {
        int token;
        QJsonObject profile;
        QString path;
    };
    QList<OvpnStore> ovpnStores;
    void storeOvpn(int token, const QJsonObject &profile, const QString &path) override
    {
        ovpnStores.append({token, profile, path});
    }

    void check(int token, const QJsonObject &profile) override { checks.append({token, profile}); }
    void readTools() override { ++toolReads; }
    void putSecrets(int token, const QString &id, const QJsonObject &secrets) override
    {
        secretPuts.append({token, id, secrets});
    }
    void vault(int token, VaultAction action, const QString &password) override
    {
        vaultCalls.append({token, action, password});
    }

    QStringList licensesGiven;
    // what the next license given gets for an answer
    QJsonObject licenseAnswer;
    int licenseRemovals = 0;

    QJsonObject installLicense(const QString &text) override
    {
        licensesGiven.append(text);
        QJsonObject out = std::exchange(licenseAnswer, {});
        if (out[u"ok"_s].toBool())
            emit licenseChanged();
        return out;
    }

    QJsonObject removeLicense() override
    {
        ++licenseRemovals;
        emit licenseChanged();
        return {{u"ok"_s, true}, {u"state"_s, u"trial"_s},       {u"until"_s, u"2027-02-07"_s},
                {u"days_left"_s, 59}, {u"buy_url"_s, u"https://example.com/buy"_s}};
    }
};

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

    static void shot(const QImage &image, const QString &name) { shot(QPixmap::fromImage(image), name); }

    // A window as macOS draws it: rounded, with a title bar in the colors of its first row and the three buttons.
    // Pixels at twice the points.
    static QImage asWindow(const QImage &content, bool dark)
    {
        const int bar = 56;
        QImage out(content.width(), content.height() + bar, QImage::Format_ARGB32_Premultiplied);
        out.fill(Qt::transparent);
        QPainter p(&out);
        p.setRenderHint(QPainter::Antialiasing);
        QPainterPath shape;
        shape.addRoundedRect(QRectF(out.rect()).adjusted(1, 1, -1, -1), 24, 24);
        p.setClipPath(shape);
        p.drawImage(QRect(0, 0, content.width(), bar), content, QRect(0, 0, content.width(), 1));
        p.drawImage(0, bar, content);
        p.setPen(Qt::NoPen);
        const QColor lights[] = {QColor(0xff5f57), QColor(0xfebc2e), QColor(0x28c840)};
        for (int i = 0; i < 3; ++i) {
            p.setBrush(lights[i]);
            p.drawEllipse(QPointF(42 + i * 40, bar / 2.0 + 4), 12, 12);
        }
        p.setClipping(false);
        p.setPen(QPen(dark ? QColor(255, 255, 255, 45) : QColor(0, 0, 0, 40), 2));
        p.setBrush(Qt::NoBrush);
        p.drawPath(shape);
        return out;
    }

    // part of a window, rounded and outlined
    static QImage asCard(const QImage &content, bool dark)
    {
        QImage out(content.size(), QImage::Format_ARGB32_Premultiplied);
        out.fill(Qt::transparent);
        QPainter p(&out);
        p.setRenderHint(QPainter::Antialiasing);
        QPainterPath shape;
        shape.addRoundedRect(QRectF(out.rect()).adjusted(1, 1, -1, -1), 24, 24);
        p.setClipPath(shape);
        p.drawImage(0, 0, content);
        p.setClipping(false);
        p.setPen(QPen(dark ? QColor(255, 255, 255, 45) : QColor(0, 0, 0, 40), 2));
        p.drawPath(shape);
        return out;
    }

    // a soft shadow under a rounded shape
    static void dropShadow(QPainter &p, const QRectF &shape, qreal radius, qreal spread)
    {
        p.save();
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(0, 0, 0, 5));
        for (qreal grow = spread; grow > 0; grow -= spread / 24)
            p.drawRoundedRect(shape.adjusted(-grow, -grow / 2, grow, grow * 1.2), radius + grow, radius + grow);
        p.restore();
    }

    // An animated PNG: each frame for its milliseconds, the later ones only where they changed
    static QByteArray animatedPng(const QList<std::pair<QImage, int>> &frames)
    {
        static const std::array<quint32, 256> table = [] {
            std::array<quint32, 256> t{};
            for (quint32 n = 0; n < 256; ++n) {
                quint32 c = n;
                for (int k = 0; k < 8; ++k)
                    c = c & 1 ? 0xedb88320u ^ (c >> 1) : c >> 1;
                t[n] = c;
            }
            return t;
        }();
        const auto crc = [](const QByteArray &bytes) {
            quint32 c = 0xffffffffu;
            for (const char b : bytes)
                c = table[(c ^ quint8(b)) & 0xff] ^ (c >> 8);
            return c ^ 0xffffffffu;
        };
        const auto be32 = [](quint32 v) {
            QByteArray b(4, '\0');
            qToBigEndian(v, b.data());
            return b;
        };
        const auto be16 = [](quint16 v) {
            QByteArray b(2, '\0');
            qToBigEndian(v, b.data());
            return b;
        };
        QByteArray out("\x89PNG\r\n\x1a\n", 8);
        const auto chunk = [&](const char *type, const QByteArray &data) {
            const QByteArray body = QByteArray(type, 4) + data;
            out += be32(quint32(data.size())) + body + be32(crc(body));
        };
        // the chunks of an image saved as a PNG of its own
        const auto chunks = [](const QImage &image) {
            QByteArray png;
            QBuffer buffer(&png);
            buffer.open(QIODevice::WriteOnly);
            image.save(&buffer, "PNG");
            QList<std::pair<QByteArray, QByteArray>> list;
            for (qsizetype at = 8; at + 12 <= png.size();) {
                const quint32 size = qFromBigEndian<quint32>(png.constData() + at);
                list.append({png.mid(at + 4, 4), png.mid(at + 8, size)});
                at += 12 + size;
            }
            return list;
        };
        quint32 sequence = 0;
        QImage previous;
        for (qsizetype i = 0; i < frames.size(); ++i) {
            const QImage image = frames[i].first.convertToFormat(QImage::Format_ARGB32);
            QRect changed = image.rect();
            if (!previous.isNull()) {
                changed = {};
                for (int y = 0; y < image.height(); ++y) {
                    const auto *a = reinterpret_cast<const QRgb *>(image.constScanLine(y));
                    const auto *b = reinterpret_cast<const QRgb *>(previous.constScanLine(y));
                    for (int x = 0; x < image.width(); ++x)
                        if (a[x] != b[x])
                            changed |= QRect(x, y, 1, 1);
                }
                if (changed.isEmpty())
                    changed = QRect(0, 0, 1, 1);
            }
            const QByteArray control = be32(quint32(changed.width())) + be32(quint32(changed.height()))
                + be32(quint32(changed.x())) + be32(quint32(changed.y())) + be16(quint16(frames[i].second))
                + be16(1000) + QByteArray(2, '\0');
            bool first = true;
            for (const auto &[type, data] : chunks(image.copy(changed))) {
                if (i == 0 && type == "IHDR") {
                    chunk("IHDR", data);
                    chunk("acTL", be32(quint32(frames.size())) + be32(0));
                } else if (type == "IDAT") {
                    if (first)
                        chunk("fcTL", be32(sequence++) + control);
                    first = false;
                    if (i == 0)
                        chunk("IDAT", data);
                    else
                        chunk("fdAT", be32(sequence++) + data);
                } else if (i == 0 && type != "IEND") {
                    chunk(type.constData(), data);
                }
            }
            previous = image;
        }
        chunk("IEND", {});
        return out;
    }

    static QPalette darkPalette(QPalette dark)
    {
        dark.setColor(QPalette::Window, QColor(0x1f1f22));
        dark.setColor(QPalette::WindowText, QColor(0xf5f5f7));
        dark.setColor(QPalette::Base, QColor(0x2a2a2e));
        dark.setColor(QPalette::Text, QColor(0xf5f5f7));
        dark.setColor(QPalette::Button, QColor(0x2a2a2e));
        dark.setColor(QPalette::ButtonText, QColor(0xf5f5f7));
        return dark;
    }

    // times in the showcase are seconds from now
    static QJsonValue fromNow(const QJsonValue &value, const QString &key = {})
    {
        if (value.isObject()) {
            QJsonObject o = value.toObject();
            for (auto it = o.begin(); it != o.end(); ++it)
                *it = fromNow(*it, it.key());
            return o;
        }
        if (value.isArray()) {
            QJsonArray a = value.toArray();
            for (auto it = a.begin(); it != a.end(); ++it)
                *it = fromNow(*it);
            return a;
        }
        if ((key == "since"_L1 || key == "until"_L1) && value.isDouble())
            return QDateTime::currentSecsSinceEpoch() + value.toInteger();
        return value;
    }

    // the next question asked gets `which` for an answer
    void answer(QMessageBox::StandardButton which)
    {
        QTimer::singleShot(0, this, [which] {
            for (QWidget *w : QApplication::topLevelWidgets()) {
                if (auto *box = qobject_cast<QMessageBox *>(w); box && box->isVisible()) {
                    if (QAbstractButton *b = box->button(which))
                        b->click();
                }
            }
        });
    }

    // the master password sheet that comes next is given `password`, and
    // the store says it went well
    void answerVault(FakeStore *store, const QString &password, bool *seen = nullptr)
    {
        QTimer::singleShot(0, this, [store, password, seen] {
            for (QWidget *w : QApplication::topLevelWidgets()) {
                auto *prompt = qobject_cast<VaultPrompt *>(w);
                if (!prompt || !prompt->isVisible())
                    continue;
                if (seen)
                    *seen = true;
                QTest::keyClicks(prompt->passwordField()->edit(), password);
                if (prompt->againField())
                    QTest::keyClicks(prompt->againField()->edit(), password);
                prompt->goButton()->click();
                if (!store->vaultCalls.isEmpty())
                    emit store->vaultDone(store->vaultCalls.last().token, {{u"ok"_s, true}});
            }
        });
    }

    void answerDestructive()
    {
        QTimer::singleShot(0, this, [] {
            for (QWidget *w : QApplication::topLevelWidgets()) {
                if (auto *box = qobject_cast<QMessageBox *>(w); box && box->isVisible()) {
                    for (QAbstractButton *b : box->buttons()) {
                        if (box->buttonRole(b) == QMessageBox::DestructiveRole)
                            b->click();
                    }
                }
            }
        });
    }

    static QMenu *menu(QMenuBar *bar, const QString &title)
    {
        for (QAction *a : bar->actions()) {
            if (a->menu() && a->text() == title)
                return a->menu();
        }
        return nullptr;
    }

    static QAction *menuItem(QMenuBar *bar, const QString &title, const QString &text)
    {
        if (QMenu *m = menu(bar, title)) {
            for (QAction *a : m->actions()) {
                if (a->text() == text)
                    return a;
            }
        }
        return nullptr;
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
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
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

        // the problem, two leftovers and the connection's own warning
        QCOMPARE(window.healthBadge(), u"4"_s);
        QVERIFY(window.banner().isEmpty());
        window.showHealth();
        QVERIFY(window.showsHealth());
        QVERIFY(list->selectedKey().isEmpty());
        QCOMPARE(window.health()->items().size(), 4);
        QVERIFY(window.health()->items().at(3).second.startsWith(u"Depot: "_s));
        shot(&window, u"window-health"_s);

        // nothing to look at
        AppState clean = m_state;
        clean.problems.clear();
        clean.leftovers.clear();
        for (ConnectionRow &row : clean.profiles)
            row.warnings.clear();
        window.setState(clean);
        QCOMPARE(window.healthBadge(), u"✓"_s);
        QCOMPARE(window.healthSummary(), u"All clear"_s);

        // what needs doing shows over every page but this one
        AppState down = m_state;
        down.service.kind = ServiceState::Kind::NotRunning;
        window.setState(down);
        QCOMPARE(window.healthBadge(), u"!"_s);
        QVERIFY(window.banner().isEmpty());
        window.showConnection(u"depot"_s);
        QVERIFY(window.banner().contains(u"not running"_s));
        shot(&window, u"window-banner"_s);
        window.setState(m_state);
        QVERIFY(window.banner().isEmpty());

        // nothing outdated stays on screen
        window.setFailed();
        QCOMPARE(list->count(), 0);
        QVERIFY(window.health()->items().isEmpty());
    }

    void mainWindowActs()
    {
        FakeStore store;
        MainWindow window(&store);
        window.setState(m_state);
        QSignalSpy connects(&window, &MainWindow::connectRequested);
        QSignalSpy disconnects(&window, &MainWindow::disconnectRequested);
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

        // the code goes in the page: giving up is all the button does
        window.showConnection(u"yard"_s);
        QVERIFY(!window.page()->codeEntry()->isHidden());
        button(u"Disconnect"_s)->click();
        QCOMPARE(disconnects.size(), 3);
        QCOMPARE(disconnects[2][0].toString(), u"yard"_s);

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

    void mainWindowSignIn()
    {
        FakeStore store;
        MainWindow window(&store);
        window.resize(1000, 700);
        AppState state = m_state;
        state.markPending({{u"head-office"_s, Pending{u"The sign-in needs you"_s, {}, true}}});
        window.setState(state);
        QSignalSpy cancelled(&window, &MainWindow::signInCancelled);
        const auto button = [&window](const QString &text) -> QPushButton * {
            for (auto *b : window.page()->findChildren<QPushButton *>()) {
                if (b->text() == text && b->isVisible())
                    return b;
            }
            return nullptr;
        };

        // the page of the sign-in, in place of the tabs, at its connection
        window.showConnection(u"lab"_s);
        auto *view = new QLabel(u"identity provider"_s);
        window.showSignIn(u"head-office"_s, view);
        QVERIFY(window.isVisible());
        QCOMPARE(window.page()->row().id, u"head-office"_s);
        QVERIFY(window.page()->showsSignIn());
        QVERIFY(view->isVisible());
        QVERIFY(!window.page()->findChild<Ui::Segmented *>()->isVisible());
        QVERIFY(!button(u"Show Sign-In"_s));
        shot(&window, u"window-sign-in"_s);

        // another connection has its tabs; back, the page is still there
        window.showConnection(u"lab"_s);
        QVERIFY(!window.page()->showsSignIn());
        QVERIFY(!view->isVisible());
        QVERIFY(window.page()->findChild<Ui::Segmented *>()->isVisible());
        window.showConnection(u"head-office"_s);
        QVERIFY(view->isVisible());

        button(u"Cancel Sign-In"_s)->click();
        QCOMPARE(cancelled.size(), 1);
        QCOMPARE(cancelled[0][0].toString(), u"head-office"_s);

        // the sign-in is over: its page goes, the tabs come back
        delete view;
        QCoreApplication::processEvents();
        QVERIFY(!window.page()->showsSignIn());
        QVERIFY(window.page()->findChild<Ui::Segmented *>()->isVisible());
        QVERIFY(button(u"Show Sign-In"_s));
    }

    void mainWindowKeepsItsRows()
    {
        // read every second while something connects: rebuilt rows would be
        // new cells each time for the accessibility of macOS
        FakeStore store;
        MainWindow window(&store);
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

    void mainWindowConfiguration()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.resize(1000, 700);
        window.setState(m_state);
        window.show();
        // the tab shows the profile of the connection shown
        window.showConnection(u"lab"_s, ConnectionPage::Configuration);
        ProfileForm *form = window.configuration();
        QCOMPARE(form->current(), u"lab"_s);
        QVERIFY(form->field(u"ike"_s));
        QVERIFY(form->removeButton()->isEnabled());
        shot(&window, u"window-configuration"_s);

        // a change not saved is asked about before something else is shown
        form->field(u"name"_s)->edit()->end(false);
        QTest::keyClicks(form->field(u"name"_s)->edit(), u" 2"_s);
        QVERIFY(form->isDirty());
        answer(QMessageBox::Cancel);
        window.showConnection(u"branch"_s);
        QCOMPARE(window.page()->row().id, u"lab"_s);
        QCOMPARE(window.list()->selectedKey(), u"lab"_s);
        answer(QMessageBox::Cancel);
        window.showSettings();
        QCOMPARE(window.view(), MainWindow::View::Connection);
        answer(QMessageBox::Discard);
        window.showConnection(u"branch"_s);
        QCOMPARE(window.page()->row().id, u"branch"_s);
        // the same tab, for the next one
        QCOMPARE(window.page()->tab(), ConnectionPage::Configuration);
        QCOMPARE(form->current(), u"branch"_s);
        QVERIFY(store.puts.isEmpty());
        // connected by TunnelDeck: it stays until it is disconnected
        QVERIFY(form->removeButton()->isEnabled());
        AppState up = m_state;
        up.profiles[1].managed = true;
        window.setState(up);
        QVERIFY(!form->removeButton()->isEnabled());

        // the next state does not undo what is being typed
        QTest::keyClicks(form->field(u"item"_s)->edit(), u"x"_s);
        window.setState(m_state);
        QVERIFY(form->isDirty());
        answer(QMessageBox::Save);
        window.showConnection(u"lab"_s);
        QCOMPARE(store.puts.size(), 1);
        QCOMPARE(store.puts[0].second, u"branch"_s);
        QCOMPARE(window.page()->row().id, u"lab"_s);

        // a new connection takes the place of the rest
        window.showNew();
        QCOMPARE(window.view(), MainWindow::View::New);
        QVERIFY(window.list()->selectedKey().isEmpty());
        ProfileForm *add = window.newConnection();
        QVERIFY(add->isDrafting());
        QTest::keyClicks(add->field(u"name"_s)->edit(), u"Depot Two"_s);
        QTest::keyClicks(add->field(u"vault"_s)->edit(), u"Work"_s);
        QTest::keyClicks(add->field(u"item"_s)->edit(), u"VPN Depot Two"_s);
        shot(&window, u"window-new"_s);
        QVERIFY(add->save());
        // shown as soon as the state has it
        AppState more = m_state;
        ConnectionRow row;
        row.id = u"depot-two"_s;
        row.name = u"Depot Two"_s;
        row.stack = u"OpenVPN"_s;
        row.kind = u"openvpn"_s;
        more.profiles.append(row);
        window.setState(more);
        QCOMPARE(window.view(), MainWindow::View::Connection);
        QCOMPARE(window.page()->row().id, u"depot-two"_s);
        QCOMPARE(window.page()->tab(), ConnectionPage::Overview);

        // given up, it goes back to what was shown
        window.showNew();
        QSignalSpy cancelled(add, &ProfileForm::cancelled);
        add->discard();
        QCOMPARE(cancelled.size(), 1);
        QCOMPARE(window.view(), MainWindow::View::Connection);
        QCOMPARE(window.page()->row().id, u"depot-two"_s);

        // removing asks first: the store is told only after
        window.showConnection(u"lab"_s, ConnectionPage::Configuration);
        answerDestructive();
        form->removeCurrent();
        QCOMPARE(store.removed, QStringList{u"lab"_s});
        QVERIFY(form->current().isEmpty());
        QCOMPARE(window.page()->row().id, u"head-office"_s);
        QCOMPARE(window.page()->tab(), ConnectionPage::Overview);
    }

    void mainWindowPages()
    {
        // its plurals
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        const auto plain = qScopeGuard([] { Translations::uninstall(); });
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.resize(1000, 700);
        window.setState(m_state);
        window.show();
        window.showSettings();
        QCOMPARE(window.view(), MainWindow::View::Settings);
        QVERIFY(window.list()->selectedKey().isEmpty());
        QCOMPARE(window.settings()->hosts(), QStringList{u"192.0.2.53"_s});
        shot(&window, u"window-settings"_s);

        // the programs are looked for once, when the page is first shown
        QCOMPARE(store.toolReads, 0);
        window.showHealth();
        QCOMPARE(store.toolReads, 1);
        emit store.toolsRead(FakeStore::fixture(u"tools"_s));
        QStringList texts;
        for (const QLabel *l : window.health()->findChildren<QLabel *>())
            texts.append(l->text());
        // the lab is an IPsec connection, and strongSwan is not there
        QVERIFY(texts.contains(u"Not found, and 1 connection needs it."_s));
        QVERIFY(texts.contains(u"/opt/homebrew/sbin/openvpn"_s));
        shot(&window, u"window-diagnostics"_s);
        window.showSettings();
        window.showHealth();
        QCOMPARE(store.toolReads, 1);

        // a file that cannot be read is said, and nothing can be changed
        store.data = {{u"ok"_s, false}, {u"error"_s, u"profiles.json: expected value at line 1 column 1"_s}};
        window.reloadSettings();
        window.showSettings();
        QVERIFY(window.banner().contains(u"expected value"_s));
        QVERIFY(!window.settings()->isEnabled());
    }

    void history()
    {
        // its plurals
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        const auto plain = qScopeGuard([] { Translations::uninstall(); });
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.resize(1000, 760);
        window.setState(m_state);
        window.show();
        HistoryPage *page = window.history();
        const QDateTime noon(QDate(2026, 12, 20), QTime(12, 0));
        page->setClock([noon] { return noon; });
        QVERIFY(store.historyReads.isEmpty());
        window.showHistory();
        QCOMPARE(window.view(), MainWindow::View::History);
        QVERIFY(window.list()->selectedKey().isEmpty());

        // the month it is, asked of the service as the page shows
        QCOMPARE(store.historyReads.size(), 1);
        QCOMPARE(store.historyReads[0].from, QDate(2026, 12, 1).startOfDay().toSecsSinceEpoch());
        QCOMPARE(store.historyReads[0].to, QDate(2027, 1, 1).startOfDay().toSecsSinceEpoch() - 1);
        QCOMPARE(page->periodText(), u"December 2026"_s);
        QCOMPARE(page->emptyText(), u"Reading the history…"_s);
        QVERIFY(!page->laterButton()->isEnabled());

        const qint64 t = noon.toSecsSinceEpoch();
        const auto record = [](const QString &profile, const QString &name, qint64 began) {
            return QJsonObject{{u"session"_s, profile + QString::number(began)}, {u"profile"_s, profile},
                               {u"name"_s, name}, {u"stack"_s, u"openvpn"_s}, {u"began"_s, began},
                               {u"connected_secs"_s, 0}};
        };
        QJsonObject morning = record(u"depot"_s, u"Depot"_s, t - 4 * 3600 - 60);
        morning[u"connected"_s] = t - 4 * 3600;
        morning[u"ended"_s] = t - 3600;
        morning[u"end"_s] = u"user"_s;
        morning[u"gateway"_s] = u"vpn.example.com"_s;
        morning[u"address"_s] = u"10.8.0.2"_s;
        morning[u"iface"_s] = u"utun9"_s;
        morning[u"routes"_s] = 2;
        morning[u"drops"_s] = QJsonArray{QJsonObject{
            {u"at"_s, t - 3 * 3600}, {u"back"_s, t - 3 * 3600 + 600}, {u"reason"_s, u"connection lost"_s}}};
        morning[u"connected_secs"_s] = 3 * 3600 - 600;
        QJsonObject refused = record(u"lab"_s, u"Lab"_s, t - 2 * 3600);
        refused[u"ended"_s] = t - 2 * 3600 + 30;
        refused[u"end"_s] = u"refused"_s;
        refused[u"detail"_s] = u"the gateway refused the username, password or code"_s;
        QJsonObject yesterday = record(u"depot"_s, u"Depot"_s, t - 26 * 3600 - 20);
        yesterday[u"connected"_s] = t - 26 * 3600;
        yesterday[u"ended"_s] = t - 25 * 3600;
        yesterday[u"end"_s] = u"dropped"_s;
        yesterday[u"detail"_s] = u"lost contact with openvpn"_s;
        yesterday[u"connected_secs"_s] = 3600;
        QJsonObject up = record(u"lab"_s, u"Lab"_s, t - 600);
        up[u"connected"_s] = t - 590;
        up[u"connected_secs"_s] = 590;
        const QJsonObject read{
            {u"ok"_s, true},
            {u"enabled"_s, true},
            {u"keep_months"_s, 3},
            {u"records"_s, QJsonArray{yesterday, morning, refused, up}},
            {u"marks"_s, QJsonArray{QJsonObject{{u"mark"_s, u"recording"_s}, {u"at"_s, t - 30 * 3600},
                                                {u"enabled"_s, false}}}},
        };
        emit store.historyRead(store.historyReads[0].token, read);

        // newest first, each with how it ended, and what happened to the history itself among them
        QStringList rows = page->rows();
        QCOMPARE(rows.size(), 5);
        QVERIFY2(rows[0].startsWith(u"Lab"_s) && rows[0].contains(u"now"_s) && rows[0].endsWith(u"Connected"_s),
                 qPrintable(rows[0]));
        QVERIFY2(rows[1].startsWith(u"Lab"_s) && rows[1].endsWith(u"Refused"_s), qPrintable(rows[1]));
        QVERIFY2(rows[2].contains(u"2 h 50 min"_s) && rows[2].endsWith(u"Disconnected"_s), qPrintable(rows[2]));
        QVERIFY2(rows[3].contains(u"1 h 0 min"_s) && rows[3].endsWith(u"Dropped"_s), qPrintable(rows[3]));
        QVERIFY2(rows[4].endsWith(u"The history was switched off"_s), qPrintable(rows[4]));
        QVERIFY(page->emptyText().isEmpty());
        QVERIFY(page->offBanner()->isHidden());
        const QString total = page->totalText();
        QVERIFY2(total.startsWith(u"3 h 59 min connected"_s), qPrintable(total));
        QVERIFY2(total.contains(u"3 connections, 1 attempt that did not connect"_s), qPrintable(total));
        QVERIFY(total.endsWith(u"December 2026"_s));
        QCOMPARE(page->shares(),
                 (QStringList{u"Depot: 3 h 50 min · 2 connections"_s, u"Lab: 9 min · 1 connection"_s}));
        // what an audit asks of one of them
        const QStringList facts = page->details(2);
        QVERIFY(facts.contains(u"Gateway: vpn.example.com"_s));
        QVERIFY(facts.contains(u"Address in the tunnel: 10.8.0.2"_s));
        QVERIFY(facts.contains(u"Interface: utun9, 2 routes"_s));
        QVERIFY2(facts.last().startsWith(u"Dropped at "_s) && facts.last().endsWith(u"back after 10 min: connection lost"_s),
                 qPrintable(facts.last()));
        QVERIFY(page->details(1).contains(u"the gateway refused the username, password or code"_s));
        QVERIFY(page->details(4).isEmpty());
        shot(&window, u"window-history"_s);

        // without the attempts that never came up
        page->attemptsSwitch()->click();
        QCOMPARE(page->rows().size(), 4);
        page->attemptsSwitch()->click();
        // one connection alone
        page->only(u"depot"_s);
        QCOMPARE(page->rows().size(), 3);
        QVERIFY2(page->totalText().startsWith(u"3 h 50 min connected · 2 connections"_s), qPrintable(page->totalText()));
        QVERIFY(page->totalText().endsWith(u"only Depot"_s));
        page->only({});
        QCOMPARE(page->rows().size(), 5);
        // an answer to an older question is not shown
        emit store.historyRead(store.historyReads[0].token - 1, {{u"ok"_s, true}, {u"enabled"_s, true}});
        QCOMPARE(page->rows().size(), 5);

        // the month before, and back; never past the month it is
        page->earlierButton()->click();
        QCOMPARE(store.historyReads.size(), 2);
        QCOMPARE(store.historyReads[1].from, QDate(2026, 11, 1).startOfDay().toSecsSinceEpoch());
        QCOMPARE(store.historyReads[1].to, QDate(2026, 12, 1).startOfDay().toSecsSinceEpoch() - 1);
        QCOMPARE(page->periodText(), u"November 2026"_s);
        QVERIFY(page->laterButton()->isEnabled());
        page->laterButton()->click();
        QCOMPARE(page->periodText(), u"December 2026"_s);
        QVERIFY(!page->laterButton()->isEnabled());
        page->periodChoice()->setCurrent(HistoryPage::Days90);
        QCOMPARE(store.historyReads.last().from, noon.addDays(-90).toSecsSinceEpoch());
        QCOMPARE(store.historyReads.last().to, t);
        page->periodChoice()->setCurrent(HistoryPage::Everything);
        QCOMPARE(store.historyReads.last().from, 0);

        // off, and it says so; nothing written in the period
        emit store.historyRead(store.historyReads.last().token, {{u"ok"_s, true}, {u"enabled"_s, false}});
        QVERIFY(!page->offBanner()->isHidden());
        QCOMPARE(page->emptyText(), u"No connections in this period."_s);
        QVERIFY(page->totalText().isEmpty());
        // the service does not answer
        emit store.historyRead(store.historyReads.last().token,
                               {{u"ok"_s, false}, {u"error"_s, u"the service is not running: no such file"_s}});
        QVERIFY2(page->emptyText().startsWith(u"The history could not be read: "_s), qPrintable(page->emptyText()));
        QVERIFY(page->offBanner()->isHidden());

        // within a period, only what of a connection falls in it counts
        HistoryPage::Record r;
        r.connected = 100;
        r.ended = 500;
        r.drops = {{200, 250, {}}, {450, 0, {}}};
        QCOMPARE(r.upWithin(0, 1000, 1000), 300);
        QCOMPARE(r.upWithin(150, 300, 1000), 100);
        QCOMPARE(r.upWithin(600, 700, 1000), 0);
        r.ended = 0;
        r.drops.removeLast();
        QCOMPARE(r.upWithin(0, 1000, 800), 650);

        // ---- how it is kept, in the settings
        store.historySets.clear();
        window.showSettings();
        SettingsPage *settings = window.settings();
        QCOMPARE(store.historySets.size(), 1);
        QVERIFY(!store.historySets[0].first && !store.historySets[0].second);
        emit store.historySet({{u"ok"_s, true}, {u"enabled"_s, true}, {u"keep_months"_s, 3}});
        QVERIFY(settings->historySwitch()->isChecked());
        QCOMPARE(settings->historyKeep()->current(), 0);
        QVERIFY(settings->historyNote().isEmpty());
        settings->historySwitch()->click();
        QCOMPARE(store.historySets.last().first, std::optional<bool>(false));
        QVERIFY(!store.historySets.last().second);
        settings->historyKeep()->setCurrent(2);
        QCOMPARE(store.historySets.last().second, std::optional<int>(12));
        settings->historyKeep()->setCurrent(3);
        QCOMPARE(store.historySets.last().second, std::optional<int>(0));
        // a number of months set elsewhere: the choice that keeps no less
        const qsizetype asked = store.historySets.size();
        emit store.historySet({{u"ok"_s, true}, {u"enabled"_s, false}, {u"keep_months"_s, 5}});
        QVERIFY(!settings->historySwitch()->isChecked());
        QCOMPARE(settings->historyKeep()->current(), 1);
        QVERIFY2(settings->historyNote().startsWith(u"Kept for 5 months"_s), qPrintable(settings->historyNote()));
        // showing how it stands asks for nothing
        QCOMPARE(store.historySets.size(), asked);
        // erased only once confirmed
        answerDestructive();
        settings->historyEraseButton()->click();
        QCOMPARE(store.historyClears, 1);
        emit store.historyCleared({{u"ok"_s, true}});
        QCOMPARE(settings->historyNote(), u"The history was erased."_s);
        emit store.historySet({{u"ok"_s, false}, {u"error"_s, u"the service is not running: no such file"_s}});
        QVERIFY(!settings->historySwitch()->isEnabled());
        shot(&window, u"window-settings-history"_s);
    }

    void mainWindowMenus()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.setState(m_state);
        QMenuBar *bar = window.menuBar();
        QStringList titles;
        for (QAction *a : bar->actions())
            titles.append(a->text());
        QCOMPARE(titles, (QStringList{u"File"_s, u"Edit"_s, u"Connection"_s, u"Connections"_s, u"View"_s,
                                      u"Window"_s, u"Help"_s}));

        // one item per connection, marked when it is up: the Help menu finds them
        QStringList names;
        for (QAction *a : menu(bar, u"Connections"_s)->actions()) {
            if (!a->isSeparator())
                names.append(a->text());
        }
        QCOMPARE(names, (QStringList{u"Head Office"_s, u"Branch && Co"_s, u"Depot"_s, u"Lab"_s, u"Store"_s,
                                     u"Yard"_s, u"Other FortiGate SSL"_s}));
        QVERIFY(menuItem(bar, u"Connections"_s, u"Depot"_s)->isChecked());
        QVERIFY(!menuItem(bar, u"Connections"_s, u"Lab"_s)->isChecked());
        menuItem(bar, u"Connections"_s, u"Depot"_s)->trigger();
        QCOMPARE(window.page()->row().id, u"depot"_s);
        QVERIFY(menuItem(bar, u"Connections"_s, u"Depot"_s)->isChecked());

        // what can be done with the one shown
        QSignalSpy disconnects(&window, &MainWindow::disconnectRequested);
        QAction *toggle = menu(bar, u"Connection"_s)->actions().first();
        QCOMPARE(toggle->text(), u"Disconnect"_s);
        toggle->trigger();
        QCOMPARE(disconnects.size(), 1);
        QVERIFY(!menuItem(bar, u"Connection"_s, u"Enter Code…"_s)->isEnabled());
        QVERIFY(!menuItem(bar, u"Connection"_s, u"Remove…"_s)->isEnabled());
        window.showConnection(u"yard"_s);
        QVERIFY(menuItem(bar, u"Connection"_s, u"Enter Code…"_s)->isEnabled());

        // the tabs, by key
        QAction *routes = menuItem(bar, u"View"_s, u"Routes"_s);
        QCOMPARE(routes->shortcut(), QKeySequence(Qt::CTRL | Qt::Key_2));
        routes->trigger();
        QCOMPARE(window.page()->tab(), ConnectionPage::Routes);
        window.showHealth();
        QVERIFY(!routes->isEnabled());
        QCOMPARE(menuItem(bar, u"File"_s, u"New Connection"_s)->shortcut(), QKeySequence(QKeySequence::New));
        QCOMPARE(menuItem(bar, u"Edit"_s, u"Settings…"_s)->menuRole(), QAction::PreferencesRole);
        QCOMPARE(menuItem(bar, u"File"_s, u"Quit TunnelDeck"_s)->menuRole(), QAction::QuitRole);
    }

    void asksForAStar()
    {
        QStandardPaths::setTestModeEnabled(true);
        const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
        QFile::remove(dir + u"/preferences.ini"_s);
        QDir().mkpath(dir);
        StarPrompt *star = StarPrompt::instance();
        QDate day(2026, 3, 2);
        QList<QUrl> opened;
        star->setClock([&day] { return day; });
        star->setOpener([&opened](const QUrl &url) { opened.append(url); });
        star->reload();
        const auto back = qScopeGuard([star, dir] {
            star->finish();
            star->reload();
            QFile::remove(dir + u"/preferences.ini"_s);
            QStandardPaths::setTestModeEnabled(false);
        });

        // all quiet: only what is idle or up
        AppState quiet = m_state;
        quiet.unmatched.clear();
        const AppState untidy = quiet;
        quiet.problems.clear();
        quiet.leftovers.clear();
        quiet.profiles.removeIf([](const ConnectionRow &r) {
            const Theme::Tone tone = Describe::tone(r);
            return tone != Theme::Tone::Idle && tone != Theme::Tone::Up;
        });
        QVERIFY(quiet.profiles.size() >= 2);
        AppState down = quiet;
        ConnectionRow &one = down.profiles.last();
        one.external = false;
        one.managed = false;
        one.session.clear();
        AppState up = down;
        up.profiles.last().managed = true;
        up.profiles.last().session = u"connected"_s;

        QuickPanel panel;
        panel.setState(quiet);
        panel.show();
        FakeStore store;
        HistoryPage page(&store);
        page.show();
        panel.show();
        QVERIFY(panel.star()->isHidden() && page.star()->isHidden());

        // what was up when the app started does not count
        star->setState(up);
        const auto connectTimes = [&](int times) {
            for (int i = 0; i < times; ++i) {
                star->setState(down);
                star->setState(up);
            }
        };
        // enough connections on one day is not enough use
        connectTimes(StarPrompt::Connections);
        QVERIFY(!star->due());
        // nor enough days with too few connections
        QFile::remove(dir + u"/preferences.ini"_s);
        for (int i = 0; i < StarPrompt::DaysOfUse; ++i) {
            day = day.addDays(1);
            star->setState(up);
        }
        connectTimes(StarPrompt::Connections - 1);
        QVERIFY(!star->due());
        QVERIFY(panel.star()->isHidden());
        // the tenth connection: both strips
        connectTimes(1);
        QVERIFY(star->due());
        QVERIFY(!panel.star()->isHidden() && !page.star()->isHidden());
        shot(&panel, u"quick-panel-star"_s);
        shot(&page, u"history-star"_s);

        // never while something asks for the user's eyes
        AppState busy = up;
        busy.profiles.first().managed = true;
        busy.profiles.first().external = false;
        busy.profiles.first().session = u"failed"_s;
        star->setState(busy);
        QVERIFY(!star->due() && panel.star()->isHidden() && page.star()->isHidden());
        AppState updating = up;
        updating.service.kind = ServiceState::Kind::Outdated;
        star->setState(updating);
        QVERIFY(!star->due());
        AppState trial = up;
        trial.license.state = LicenseInfo::State::Trial;
        trial.license.daysLeft = 10;
        star->setState(trial);
        QVERIFY(!star->due());
        // nor beside what Diagnostics has to show
        AppState leftovers = up;
        leftovers.problems = untidy.problems;
        leftovers.leftovers = untidy.leftovers;
        QVERIFY(!leftovers.problems.isEmpty() || !leftovers.leftovers.isEmpty());
        star->setState(leftovers);
        QVERIFY(!star->due());
        star->setFailed();
        QVERIFY(!star->due());
        star->setState(up);
        QVERIFY(star->due() && !panel.star()->isHidden());

        // seen on three days, unanswered: no more
        day = day.addDays(1);
        panel.hide();
        panel.show();
        QVERIFY(star->due());
        day = day.addDays(1);
        panel.hide();
        panel.show();
        QVERIFY(star->due());
        day = day.addDays(1);
        star->setState(up);
        QVERIFY(!star->due());
        QVERIFY(panel.star()->isHidden() && page.star()->isHidden());
        QVERIFY(opened.isEmpty());

        // the close is an answer, on either strip, for both
        QFile::remove(dir + u"/preferences.ini"_s);
        for (int i = 0; i < StarPrompt::DaysOfUse; ++i) {
            day = day.addDays(1);
            star->setState(up);
        }
        connectTimes(StarPrompt::Connections);
        QVERIFY(!panel.star()->isHidden() && !page.star()->isHidden());
        QTest::mouseClick(page.star()->closeButton(), Qt::LeftButton);
        QVERIFY(panel.star()->isHidden() && page.star()->isHidden());
        day = day.addDays(30);
        connectTimes(3);
        QVERIFY(!star->due());
        QVERIFY(opened.isEmpty());

        // the button hands the page to the browser, closes the panel, and
        // is an answer too
        QFile::remove(dir + u"/preferences.ini"_s);
        for (int i = 0; i < StarPrompt::DaysOfUse; ++i) {
            day = day.addDays(1);
            star->setState(up);
        }
        connectTimes(StarPrompt::Connections);
        QVERIFY(!panel.star()->isHidden());
        // (a popup, where the panel is one, went away with the other window)
        panel.show();
        QTest::mouseClick(panel.star()->button(), Qt::LeftButton);
        QCOMPARE(opened, QList<QUrl>{QUrl(u"https://github.com/iagodpassos/TunnelDeck"_s)});
        QVERIFY(!panel.isVisible());
        QVERIFY(page.star()->isHidden());
        QVERIFY(!star->due());

        // the Help menu has the page at any time
        MainWindow window(&store);
        QAction *item = menuItem(window.menuBar(), u"Help"_s, u"Star TunnelDeck on GitHub"_s);
        QVERIFY(item);
        item->trigger();
        QCOMPARE(opened.size(), 2);
    }

    void saysWhenANewerVersionCameOut()
    {
        QStandardPaths::setTestModeEnabled(true);
        const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
        QFile::remove(dir + u"/preferences.ini"_s);
        QDir().mkpath(dir);
        UpdateCheck *check = UpdateCheck::instance();
        QDateTime now(QDate(2026, 3, 2), QTime(9, 0), QTimeZone::utc());
        QList<UpdateCheck::Answer> asked;
        QList<QUrl> opened;
        check->setClock([&now] { return now; });
        check->setCurrent(u"0.2.0"_s);
        check->setFetcher([&asked](UpdateCheck::Answer answer) { asked.append(std::move(answer)); });
        check->setOpener([&opened](const QUrl &url) { opened.append(url); });
        check->reload();
        const auto back = qScopeGuard([check, dir] {
            check->setClock([] { return QDateTime::currentDateTimeUtc(); });
            check->setCurrent({});
            check->setFetcher([](UpdateCheck::Answer) {});
            check->setOpener([](const QUrl &) {});
            QFile::remove(dir + u"/preferences.ini"_s);
            check->reload();
            QStandardPaths::setTestModeEnabled(false);
        });
        const auto found = [&asked](const QString &latest) {
            asked.takeLast()(QJsonObject{{u"ok"_s, true}, {u"latest"_s, latest}});
        };

        FakeStore store;
        MainWindow window(&store);
        QuickPanel panel;
        SettingsPage *settings = window.settings();
        // off until the user turns it on: nothing is asked
        QVERIFY(!check->enabled() && !check->available());
        QVERIFY(window.update()->isHidden() && panel.update()->isHidden());
        QVERIFY(!settings->updateSwitch()->isChecked());
        QCOMPARE(settings->updateState()->text(), u"This is TunnelDeck 0.2.0."_s);
        check->tick();
        now = now.addDays(2);
        check->tick();
        QVERIFY(asked.isEmpty());

        // turned on: the first question, asked at once, and once
        QTest::mouseClick(settings->updateSwitch(), Qt::LeftButton);
        QVERIFY(check->enabled());
        QCOMPARE(asked.size(), 1);
        QVERIFY(check->isChecking() && !settings->updateNowButton()->isEnabled());
        QCOMPARE(settings->updateState()->text(), u"Looking…"_s);
        check->tick();
        check->checkNow();
        QCOMPARE(asked.size(), 1);
        found(u"0.2.0"_s);
        QVERIFY(!check->isChecking() && !check->available());
        QCOMPARE(check->lastChecked(), now);
        QVERIFY(settings->updateState()->text().startsWith(u"This is TunnelDeck 0.2.0, the latest version."_s));
        QVERIFY(settings->updatePageButton()->isHidden());

        // not again before a day went by
        now = now.addSecs(23 * 60 * 60);
        check->tick();
        QVERIFY(asked.isEmpty());
        now = now.addSecs(2 * 60 * 60);
        check->tick();
        QCOMPARE(asked.size(), 1);
        found(u"0.3.0"_s);
        QVERIFY(check->available());
        QVERIFY(!window.update()->isHidden() && !panel.update()->isHidden());
        QCOMPARE(window.update()->text(), u"TunnelDeck 0.3.0 is available."_s);
        QCOMPARE(settings->updateState()->text(), u"TunnelDeck 0.3.0 is available. This is TunnelDeck 0.2.0."_s);
        QVERIFY(!settings->updatePageButton()->isHidden());
        window.resize(1000, 680);
        window.show();
        QVERIFY(QTest::qWaitForWindowExposed(&window));
        shot(&window, u"window-update"_s);
        // the request for a star waits its turn
        QVERIFY(!StarPrompt::instance()->due());

        // the button leads to the release's page, and takes nothing away
        QTest::mouseClick(panel.update()->button(), Qt::LeftButton);
        QCOMPARE(opened, QList<QUrl>{QUrl(u"https://github.com/iagodpassos/TunnelDeck/releases/tag/v0.3.0"_s)});
        QVERIFY(check->available());

        // skipped on one strip: gone from both, and found again in Settings
        QTest::mouseClick(window.update()->closeButton(), Qt::LeftButton);
        QVERIFY(!check->available() && check->isNewer());
        QVERIFY(window.update()->isHidden() && panel.update()->isHidden());
        QVERIFY(!settings->updatePageButton()->isHidden());
        // the same version, a day later, stays skipped; the next one does not
        now = now.addDays(1);
        check->tick();
        found(u"0.3.0"_s);
        QVERIFY(!check->available());
        now = now.addDays(1);
        check->tick();
        found(u"0.3.1"_s);
        QVERIFY(check->available());
        QCOMPARE(panel.update()->text(), u"TunnelDeck 0.3.1 is available."_s);

        // a question without an answer says so in Settings only, keeps what
        // was known, and is asked again within the hour
        now = now.addDays(1);
        check->tick();
        asked.takeLast()(QJsonObject{{u"ok"_s, false},
                                    {u"error"_s, u"asking GitHub for the latest version: timeout: global"_s}});
        QVERIFY(check->available());
        QCOMPARE(settings->updateState()->text(), u"Could not look: asking GitHub for the latest version: timeout: global"_s);
        check->tick();
        QVERIFY(asked.isEmpty());
        now = now.addSecs(UpdateCheck::Again + 1);
        check->tick();
        QCOMPARE(asked.size(), 1);
        // nor is an answer that is no version taken
        found(u"0.4.0<b>"_s);
        QVERIFY(!check->problem().isEmpty());
        QCOMPARE(check->latest(), u"0.3.1"_s);

        // turned off: no strip and no question, but for the one the user asks
        QTest::mouseClick(settings->updateSwitch(), Qt::LeftButton);
        QVERIFY(!check->enabled() && !check->available());
        QVERIFY(window.update()->isHidden() && panel.update()->isHidden());
        now = now.addDays(3);
        check->tick();
        QVERIFY(asked.isEmpty());
        QTest::mouseClick(settings->updateNowButton(), Qt::LeftButton);
        QCOMPARE(asked.size(), 1);
        found(u"0.3.1"_s);
        QVERIFY(check->problem().isEmpty() && !check->available());
        // turned on again, it asks only when a day went by
        QTest::mouseClick(settings->updateSwitch(), Qt::LeftButton);
        QVERIFY(check->enabled() && check->available() && asked.isEmpty());

        // what a file someone edited holds is no version
        {
            QSettings prefs(Preferences::path(), QSettings::IniFormat);
            prefs.setValue(u"update/latest"_s, u"9.9.9/../../evil"_s);
        }
        check->reload();
        QVERIFY(!check->available() && check->latest().isEmpty());
        QCOMPARE(check->page(), QUrl(u"https://github.com/iagodpassos/TunnelDeck/releases"_s));
        {
            QSettings prefs(Preferences::path(), QSettings::IniFormat);
            prefs.setValue(u"update/latest"_s, u"0.3.1"_s);
        }
        // once this copy is that version, there is nothing to say
        check->setCurrent(u"0.3.1"_s);
        check->reload();
        QVERIFY(!check->available() && !check->isNewer());
        QVERIFY(window.update()->isHidden());
        // nor to a copy ahead of the releases
        check->setCurrent(u"0.4.0"_s);
        check->reload();
        QVERIFY(!check->available());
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
        QVERIFY(tile(u"depot"_s)->dismiss()->isHidden() && tile(u"lab"_s)->dismiss()->isHidden());
        // failed: tried again, or let go of
        QVERIFY(tile(u"store"_s)->toggle()->isHidden() && !tile(u"store"_s)->retry()->isHidden());
        QVERIFY(!tile(u"store"_s)->dismiss()->isHidden());
        tile(u"store"_s)->retry()->click();
        QCOMPARE(connects.size(), 2);
        tile(u"store"_s)->dismiss()->click();
        QCOMPARE(disconnects.size(), 2);
        QCOMPARE(disconnects[1][0].toString(), u"store"_s);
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

        // 1Password asking to approve takes the click and the focus: it stays
        // while the credentials are read, and goes as before afterwards
        AppState reading = m_state;
        reading.markPending({{u"lab"_s, Pending{}}});
        panel.setState(reading);
        panel.leave();
        QVERIFY(panel.isVisible());
        panel.setState(approve);
        QVERIFY(panel.isVisible());
        panel.leave();
        QVERIFY(panel.isHidden());
        panel.show();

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

    void codeEntry()
    {
        QCOMPARE(CodeEntry::clean(u" 123 456\n"_s), u"123456"_s);
        QCOMPARE(CodeEntry::clean(u"12-34"_s), u"1234"_s);
        QVERIFY(CodeEntry::acceptable(u"AB12cd"_s));
        for (const QString &bad : {u"123"_s, u"12345678901234567"_s, u"ação1"_s, u"12 34"_s})
            QVERIFY2(!CodeEntry::acceptable(bad), qPrintable(bad));

        const qint64 now = QDateTime::currentSecsSinceEpoch();
        AppState state = m_state;
        state.profiles[5].codeUntil = now + 120;
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.resize(1000, 700);
        QSignalSpy answered(&window, &MainWindow::codeAnswered);
        QSignalSpy disconnects(&window, &MainWindow::disconnectRequested);
        // a code asked for brings the window, at its connection
        window.setState(state);
        QVERIFY(window.isVisible());
        QCOMPARE(window.view(), MainWindow::View::Connection);
        QCOMPARE(window.page()->row().id, u"yard"_s);
        CodeEntry *entry = window.page()->codeEntry();
        QVERIFY(entry->isVisible());
        bool counting = false;
        for (auto *l : window.page()->findChildren<QLabel *>())
            counting |= l->isVisible() && l->text().contains(u"second(s) left"_s);
        QVERIFY(counting);
        shot(&window, u"window-code"_s);

        // only letters and digits get in
        QTest::keyClicks(entry->field(), u"12 3"_s);
        QCOMPARE(entry->field()->text(), u"123"_s);
        QVERIFY(!entry->sendButton()->isEnabled());
        // the second's tick keeps what is being typed
        window.setState(state);
        QCOMPARE(entry->field()->text(), u"123"_s);
        QTest::keyClicks(entry->field(), u"4"_s);
        QVERIFY(entry->sendButton()->isEnabled());
        entry->sendButton()->click();
        QCOMPARE(answered.size(), 1);
        QCOMPARE(answered[0][0].toString(), u"yard"_s);
        QCOMPARE(answered[0][1].toString(), u"1234"_s);
        QVERIFY(!entry->sendButton()->isEnabled());
        QVERIFY(!entry->field()->isEnabled());
        window.setState(state);
        QVERIFY(entry->sent());
        bool sent = false;
        for (auto *l : window.page()->findChildren<QLabel *>())
            sent |= l->isVisible() && l->text().startsWith(u"Code sent"_s);
        QVERIFY(sent);
        QCOMPARE(disconnects.size(), 0);

        // the gateway asks again: back to it, with an empty field
        window.showConnection(u"lab"_s);
        state.profiles[5].codeUntil = now + 200;
        window.setState(state);
        QCOMPARE(window.page()->row().id, u"yard"_s);
        QVERIFY(!entry->sent());
        QVERIFY(entry->field()->text().isEmpty());
        QVERIFY(entry->field()->isEnabled());

        // a pasted code is sent at once, without its spaces
        QGuiApplication::clipboard()->setText(u" 654 321 "_s);
        entry->pasteButton()->click();
        QCOMPARE(answered.size(), 2);
        QCOMPARE(answered[1][1].toString(), u"654321"_s);

        // over the configuration too
        window.showConnection(u"yard"_s, ConnectionPage::Configuration);
        state.profiles[5].codeUntil = now + 300;
        window.setState(state);
        QVERIFY(entry->isVisible());
        QVERIFY(entry->field()->isEnabled());

        // an edit in course keeps its place: only the window comes
        window.showConnection(u"lab"_s, ConnectionPage::Configuration);
        ProfileForm *form = window.configuration();
        QTest::keyClicks(form->field(u"name"_s)->edit(), u" 2"_s);
        QVERIFY(form->isDirty());
        state.profiles[5].codeUntil = now + 400;
        window.setState(state);
        QCOMPARE(window.page()->row().id, u"lab"_s);
        QVERIFY(form->isDirty());
        // asked for, it comes once the edit is settled
        answer(QMessageBox::Discard);
        menuItem(window.menuBar(), u"Connections"_s, u"Yard"_s)->trigger();
        QCOMPARE(window.page()->row().id, u"yard"_s);
        QVERIFY(entry->field()->isEnabled());

        // too late
        state.profiles[5].codeUntil = now - 1;
        window.setState(state);
        QVERIFY(!entry->field()->isEnabled());
        QVERIFY(!entry->sendButton()->isEnabled());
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
        // a connection on its way goes before a failure
        AppState busy = s;
        busy.markPending({{u"lab"_s, Pending{}}});
        QCOMPARE(TrayController::kindOf(busy), K::Busy);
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

#ifdef Q_OS_LINUX
    void trayColorIsThePanels()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());
        const QByteArray names[] = {"XDG_CURRENT_DESKTOP", "XDG_CONFIG_HOME", "XDG_DATA_HOME"};
        QList<std::pair<QByteArray, std::optional<QByteArray>>> saved;
        for (const QByteArray &name : names)
            saved.append({name, qEnvironmentVariableIsSet(name) ? std::optional(qgetenv(name)) : std::nullopt});
        const auto restore = qScopeGuard([&saved] {
            for (const auto &[name, value] : saved)
                value ? qputenv(name, *value) : qunsetenv(name);
        });
        qputenv("XDG_CONFIG_HOME", home.filePath(u"config"_s).toLocal8Bit());
        qputenv("XDG_DATA_HOME", home.filePath(u"data"_s).toLocal8Bit());
        const auto write = [&home](const QString &path, const QByteArray &text) {
            QDir().mkpath(QFileInfo(home.filePath(path)).path());
            QFile f(home.filePath(path));
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write(text);
        };
        const QColor windows = QApplication::palette().color(QPalette::WindowText);

        // Plasma's dark panel over light windows: the style's own colors,
        // here from the global theme
        qputenv("XDG_CURRENT_DESKTOP", "KDE");
        write(u"config/kdedefaults/plasmarc"_s, "[Theme]\nname=night\n");
        write(u"data/plasma/desktoptheme/night/colors"_s,
              "[Colors:Window]\nBackgroundNormal=32,35,38\nForegroundNormal=252,252,252\n");
        QCOMPARE(Platform::trayColor(), QColor(252, 252, 252));
        // the user's own choice wins; a style without colors follows the
        // color scheme, as the windows do
        write(u"config/plasmarc"_s, "[Theme]\nname=default\n");
        QCOMPARE(Platform::trayColor(), windows);

        // GNOME's top bar is dark in light mode too
        qputenv("XDG_CURRENT_DESKTOP", "ubuntu:GNOME");
        QVERIFY(Platform::trayColor().lightness() > 200);
        qputenv("XDG_CURRENT_DESKTOP", "XFCE");
        QCOMPARE(Platform::trayColor(), windows);
    }
#endif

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

        // a plain binary has no notification center, nor has a desktop
        // without a notification server: the tray icon shows it
#ifdef Q_OS_LINUX
        if (QDBusConnectionInterface *bus = QDBusConnection::sessionBus().interface();
            bus && bus->isServiceRegistered(u"org.freedesktop.Notifications"_s))
            return;
#endif
        Notifier notifier;
        QSignalSpy fallback(&notifier, &Notifier::fallback);
        QSignalSpy clicked(&notifier, &Notifier::clicked);
        notifier.post({u"state-depot"_s, u"Depot went down"_s, u"x"_s, u"depot"_s, u"depot"_s, Notice::Action::Open});
        QTRY_COMPARE(fallback.size(), 1);
        notifier.fallbackClicked();
        QCOMPARE(clicked.size(), 1);
        QCOMPARE(clicked[0][0].toString(), u"depot"_s);
    }

    // Linux, from the desktop tests (TD_DESKTOP_NOTIFY): notices on the real
    // desktop, which those tests look at and click
    void desktopNotices()
    {
#ifdef Q_OS_LINUX
        if (qEnvironmentVariableIsEmpty("TD_DESKTOP_NOTIFY"))
            QSKIP("only from the desktop tests");
        // the app's, as main() sets it: its picture goes with each notice
        QGuiApplication::setWindowIcon(QIcon(u":/icon/tunneldeck.svg"_s));
        const auto restore = qScopeGuard([] { QGuiApplication::setWindowIcon({}); });
        Notifier notifier;
        QSignalSpy clicked(&notifier, &Notifier::clicked);
        QSignalSpy fallback(&notifier, &Notifier::fallback);
        // shown, then withdrawn
        notifier.post({u"state-lab"_s, u"Lab went down"_s, u"Soon withdrawn"_s, u"lab"_s, u"lab"_s,
                       Notice::Action::Open});
        QTest::qWait(5000);
        notifier.withdraw({u"state-lab"_s});
        QTest::qWait(2000);
        // a name with an ampersand, and what looks like markup: text, as given
        notifier.post({u"state-branch"_s, u"Branch & Co went down"_s, u"<b>Not bold</b> & plain"_s, u"branch"_s,
                       u"branch"_s, Notice::Action::Open});
        QTRY_VERIFY_WITH_TIMEOUT(clicked.size() == 1, 40000);
        QCOMPARE(clicked[0][0].toString(), u"branch"_s);
        QCOMPARE(fallback.size(), 0);
#else
        QSKIP("Linux only");
#endif
    }

    void healthCleansUp()
    {
        HealthPage page;
        AppState s = m_state;
        page.setState(s);
        // what the fixture's dead tunnels left is not TunnelDeck's to remove
        QVERIFY(!page.cleanButton()->isVisibleTo(&page));

        s.leftovers.append({u"DNS entry tunneldeck-ghost belongs to utun42, which is gone"_s, true, true});
        page.setState(s);
        QVERIFY(page.cleanButton()->isVisibleTo(&page));
        QSignalSpy asked(&page, &HealthPage::cleanRequested);
        answer(QMessageBox::Cancel);
        page.cleanButton()->click();
        QCOMPARE(asked.size(), 0);
        answerDestructive();
        page.cleanButton()->click();
        QCOMPARE(asked.size(), 1);
        QVERIFY(!page.cleanButton()->isEnabled());

        page.setCleaned(QJsonObject{{u"ok"_s, true},
                                    {u"removed"_s, QJsonArray{u"DNS entry tunneldeck-ghost"_s}},
                                    {u"failed"_s, QJsonArray{}}});
        QVERIFY(page.cleanButton()->isEnabled());
        QCOMPARE(page.cleanNote(), u"Removed: DNS entry tunneldeck-ghost."_s);
        page.setTools(FakeStore::fixture(u"tools"_s), QJsonArray{QJsonObject{{u"stack"_s, u"openvpn"_s}}});
        page.resize(760, 1100);
        shot(&page, u"health-clean"_s);
        page.setCleaned(QJsonObject{{u"ok"_s, false}, {u"error"_s, u"the service is not running: gone"_s}});
        QCOMPARE(page.cleanNote(), u"Not removed: the service is not running: gone."_s);
        // once gone from the list, so is the bar
        s.leftovers.removeLast();
        page.setState(s);
        QVERIFY(!page.cleanButton()->isVisibleTo(&page));
    }

    void toolsCountWhoNeedsThem()
    {
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        const auto plain = qScopeGuard([] { Translations::uninstall(); });
        const QJsonObject missing{{u"ok"_s, true}, {u"tools"_s, QJsonArray{QJsonObject{{u"name"_s, u"op"_s}}}}};
        const QJsonObject item{{u"source"_s, u"1password"_s}, {u"vault"_s, u"Work"_s}, {u"item"_s, u"VPN"_s}};
        const QJsonObject here{{u"source"_s, u"local"_s}, {u"fields"_s, QJsonObject{}}};
        const QJsonArray profiles{QJsonObject{{u"stack"_s, u"forti"_s}, {u"credential"_s, item}},
                                  QJsonObject{{u"stack"_s, u"openvpn"_s}, {u"credential"_s, here}}};
        const auto said = [](const HealthPage &page, const QString &text) {
            for (const QLabel *l : page.findChildren<QLabel *>()) {
                if (l->text() == text)
                    return true;
            }
            return false;
        };
        // op only for the connection that reads an item
        auto page = std::make_unique<HealthPage>();
        page->setTools(missing, profiles, true);
        QVERIFY(said(*page, u"Not found, and 1 connection needs it."_s));
        // and for none while 1Password is turned off
        page = std::make_unique<HealthPage>();
        page->setTools(missing, profiles, false);
        QVERIFY(said(*page, u"Not found; no connection needs it."_s));
    }

    void noticesIgnoreAServiceThatDoesNotAnswer()
    {
        Notices notices;
        AppState s = m_state;
        s.profiles[3].managed = true;
        s.profiles[3].session = u"connected"_s;
        s.profiles[3].iface = u"utun12"_s;
        s.profiles[3].since = 1000;
        // the app opens before the service takes it: the connections are not known yet
        AppState unknown = s;
        unknown.service.kind = ServiceState::Kind::Outdated;
        unknown.profiles[3].managed = false;
        unknown.profiles[3].session.clear();
        QVERIFY(notices.update(unknown, 1000).posted.isEmpty());
        // then it does, and Lab was up all along
        QVERIFY(notices.update(s, 1100).posted.isEmpty());
        // the service restarts (Update…) and takes the tunnel back
        unknown.service.kind = ServiceState::Kind::NotRunning;
        auto changes = notices.update(unknown, 1200);
        QVERIFY(changes.posted.isEmpty());
        QVERIFY(changes.withdrawn.isEmpty());
        QVERIFY(notices.update(s, 1210).posted.isEmpty());
        // and a real disconnection still is news, with the time since it came up
        AppState down = s;
        down.profiles[3].managed = false;
        down.profiles[3].session.clear();
        changes = notices.update(down, 4600);
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].title, u"Lab is disconnected"_s);
        QCOMPARE(changes.posted[0].body, u"It was up for 1 h 0 min."_s);
    }

    void noticesSayWhatWasAsked()
    {
        Notices notices;
        AppState s = m_state;
        notices.update(s, 1000);

        // asked for, and up
        s.markPending({{u"lab"_s, Pending{u"Connecting…"_s}}});
        QVERIFY(notices.update(s, 1001).posted.isEmpty());
        s.markPending({});
        s.profiles[3].managed = true;
        s.profiles[3].session = u"connected"_s;
        s.profiles[3].iface = u"utun12"_s;
        s.profiles[3].routes = {u"10.9.0.0/16"_s};
        s.profiles[3].since = 1000;
        auto changes = notices.update(s, 1010);
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].id, u"state-lab"_s);
        QCOMPARE(changes.posted[0].title, u"Lab is connected"_s);
        QCOMPARE(changes.posted[0].body, u"On utun12, with 1 route(s)."_s);
        QCOMPARE(changes.posted[0].kind, Notice::Kind::Activity);
        QVERIFY(notices.update(s, 1020).posted.isEmpty());

        // let go: said in place of the other, with how long it was up
        s.markPending({{u"lab"_s, Pending{u"Disconnecting…"_s}}});
        QVERIFY(notices.update(s, 4000).posted.isEmpty());
        s.markPending({});
        s.profiles[3].managed = false;
        s.profiles[3].session.clear();
        s.profiles[3].iface.clear();
        changes = notices.update(s, 4600);
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].id, u"state-lab"_s);
        QCOMPARE(changes.posted[0].title, u"Lab is disconnected"_s);
        QCOMPARE(changes.posted[0].body, u"It was up for 1 h 0 min."_s);
        QCOMPARE(changes.posted[0].kind, Notice::Kind::Activity);
        QVERIFY(changes.withdrawn.isEmpty());

        // up before the app was: its end is news too
        s.profiles[2].managed = false;
        s.profiles[2].session.clear();
        changes = notices.update(s, 4700);
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].title, u"Depot is disconnected"_s);

        // one that dropped and came back is not a new connection
        s.profiles[3].managed = true;
        s.profiles[3].session = u"connected"_s;
        notices.update(s, 5000);
        s.profiles[3].session = u"reconnecting"_s;
        notices.update(s, 5100);
        s.profiles[3].session = u"connected"_s;
        changes = notices.update(s, 5200);
        QCOMPARE(changes.posted.size(), 1);
        QCOMPARE(changes.posted[0].kind, Notice::Kind::Back);
        // and one that failed says nothing more when let go
        s.profiles[3].session = u"failed"_s;
        notices.update(s, 5300);
        s.profiles[3].managed = false;
        s.profiles[3].session.clear();
        changes = notices.update(s, 5400);
        QVERIFY(changes.posted.isEmpty());
        QCOMPARE(changes.withdrawn, QStringList{u"state-lab"_s});
    }

    void noticesCanBeTurnedOff()
    {
        QStandardPaths::setTestModeEnabled(true);
        const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
        QFile::remove(dir + u"/preferences.ini"_s);
        QDir().mkpath(dir);

        Notices notices;
        notices.update(m_state);
        AppState s = m_state;
        s.profiles[2].session = u"reconnecting"_s;
        QCOMPARE(notices.update(s).posted[0].kind, Notice::Kind::Trouble);
        s.profiles[2].session = u"connected"_s;
        QCOMPARE(notices.update(s).posted[0].kind, Notice::Kind::Back);
        s.profiles[3].managed = true;
        s.profiles[3].session = u"needs_code"_s;
        auto changes = notices.update(s);
        QCOMPARE(changes.posted[0].kind, Notice::Kind::Input);

        QVERIFY(Preferences::notifies(Notice::Kind::Input));
        Preferences::setNotifies(Notice::Kind::Input, false);
        QVERIFY(!Preferences::notifies(Notice::Kind::Input));
        QVERIFY(Preferences::notifies(Notice::Kind::Back));
        changes.withdrawn = {u"code-yard"_s};
        Preferences::filter(changes);
        QVERIFY(changes.posted.isEmpty());
        // what is over still goes away
        QCOMPARE(changes.withdrawn, QStringList{u"code-yard"_s});
        Preferences::setNotifies(Notice::Kind::Input, true);
    }

    void trayClicks()
    {
        QStandardPaths::setTestModeEnabled(true);
        const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
        QDir().mkpath(dir);
        QFile::remove(dir + u"/preferences.ini"_s);
        const auto reset = qScopeGuard([dir] { QFile::remove(dir + u"/preferences.ini"_s); });

        TrayController tray;
        tray.setState(m_state);
        QSignalSpy window(&tray, &TrayController::panelRequested);
        // the window on a click, the quick panel on a right click
        tray.click(false);
        QCOMPARE(window.size(), 1);
        QVERIFY(!tray.panel().isVisible());
        tray.click(true);
        QVERIFY(tray.panel().isVisible());
        QCOMPARE(window.size(), 1);
        tray.click(true);
        QVERIFY(!tray.panel().isVisible());

        // the other way round
        Preferences::setOnClick(false, Preferences::Click::Panel);
        Preferences::setOnClick(true, Preferences::Click::Window);
        QTest::qWait(350);
        tray.click(false);
        QVERIFY(tray.panel().isVisible());
        tray.click(true);
        QVERIFY(!tray.panel().isVisible());
        QCOMPARE(window.size(), 2);

        // chosen in the settings
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        SettingsPage settings(&store);
        settings.setData(store.data);
        QCOMPARE(settings.clickChoice(false)->current(), 1);
        QCOMPARE(settings.clickChoice(true)->current(), 0);
        settings.clickChoice(true)->setCurrent(1);
        QCOMPARE(Preferences::onClick(true), Preferences::Click::Panel);
        settings.clickChoice(false)->setCurrent(0);
        QCOMPARE(Preferences::onClick(false), Preferences::Click::Window);
    }

    void reopenWhenReplaced()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString file = dir.filePath(u"TunnelDeck"_s);
        const auto write = [&file] {
            QFile f(file);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write("app");
        };
        write();
        Reopen::remember(file);
        QVERIFY(!Reopen::needed());
        // an update puts a new copy in its place, while the running one is
        // still in use (Linux would give a freed inode to the new copy)
        QFile running(file);
        QVERIFY(running.open(QIODevice::ReadOnly));
        QFile::remove(file);
        QVERIFY(Reopen::needed());
        write();
        QVERIFY(Reopen::needed());
        running.close();
        Reopen::remember();
        QVERIFY(!Reopen::needed());

        const auto shown = [](QWidget *in, const QString &text) {
            for (const Ui::Button *b : in->findChildren<Ui::Button *>()) {
                if (b->text() == text && b->isVisibleTo(in))
                    return true;
            }
            return false;
        };
        AppState s = m_state;
        s.service.kind = ServiceState::Kind::Replaced;
        QuickPanel panel;
        panel.setState(s);
        panel.show();
        QVERIFY(shown(&panel, u"Open Again"_s));
        QVERIFY(!shown(&panel, u"Update…"_s));
        shot(&panel, u"replaced-panel"_s);
        FakeStore store;
        MainWindow main(&store);
        main.resize(1000, 700);
        main.setState(s);
        main.show();
        QVERIFY(shown(&main, u"Open Again"_s));
        QVERIFY(!shown(&main, u"Update…"_s));
        QVERIFY(main.banner().contains(u"open it again"_s));
    }

    void assistantAddsAConnectionOneQuestionAtATime()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        const QJsonObject tools = FakeStore::fixture(u"tools"_s);
        SetupAssistant a(&store);
        a.setAnimated(false);
        a.resize(720, 620);
        // as on a computer without 1Password: everything is typed here
        store.data[u"onepassword_on"_s] = false;
        a.setData(store.data);
        a.show();
        using Step = SetupAssistant::Step;
        QCOMPARE(a.step(), Step::Start);
        QVERIFY(!a.isDirty() && !a.backButton()->isVisible() && !a.continueButton()->isVisible());
        shot(&a, u"assistant-start"_s);

        // an address and a password: the least a FortiGate needs
        a.kindButton(u"forti"_s)->click();
        QCOMPARE(a.step(), Step::Details);
        QVERIFY(a.isDirty() && !a.field(u"psk"_s));
        a.next();
        QCOMPARE(a.step(), Step::Details);
        QCOMPARE(a.problem(), u"Give the connection a name."_s);
        QVERIFY(a.field(u"name"_s)->hasProblem());
        a.field(u"name"_s)->setText(u"Warehouse"_s);
        a.field(u"address"_s)->setText(u"https://vpn.example.com:10443"_s);
        a.field(u"username"_s)->setText(u"ana"_s);
        a.next();
        QCOMPARE(a.problem(), u"The password is needed."_s);
        a.field(u"password"_s)->setText(u"s3cret"_s);
        shot(&a, u"assistant-details"_s);
        a.next();
        QCOMPARE(a.step(), Step::Traffic);
        QCOMPARE(a.traffic()->current(), 0);
        shot(&a, u"assistant-traffic"_s);
        // back keeps what was typed
        a.back();
        QCOMPARE(a.field(u"address"_s)->text(), u"vpn.example.com:10443"_s);
        a.next();
        a.next();
        QCOMPARE(store.toolReads, 1);
        QVERIFY(store.puts.isEmpty());

        // the program is not there: said before anything is saved
        const auto with = [&tools](const QJsonValue &path) {
            QJsonArray list = tools[u"tools"_s].toArray();
            list.append(QJsonObject{{u"name"_s, u"openconnect"_s},
                                    {u"stacks"_s, QJsonArray{u"forti"_s, u"cisco"_s}},
                                    {u"path"_s, path}});
            QJsonObject out = tools;
            out[u"tools"_s] = list;
            return out;
        };
        const QJsonObject none = with(QJsonValue::Null);
        emit store.toolsRead(none);
        QCOMPARE(a.step(), Step::Prepare);
        QVERIFY(store.puts.isEmpty());
        QVERIFY(SetupAssistant::installScript(u"forti"_s).contains(u"install openconnect"_s));
        shot(&a, u"assistant-prepare"_s);
        QSignalSpy found(&a, &SetupAssistant::toolFound);
        QSignalSpy finished(&a, &SetupAssistant::finished);
        a.againButton()->click();
        emit store.toolsRead(none);
        QCOMPARE(a.problem(), u"openconnect is not there yet."_s);
        a.againButton()->click();
        emit store.toolsRead(with(u"/opt/homebrew/bin/openconnect"_s));
        QCOMPARE(found.size(), 1);

        QCOMPARE(store.puts.size(), 1);
        const QJsonObject sent = store.puts[0].first;
        QCOMPARE(sent[u"name"_s].toString(), u"Warehouse"_s);
        QCOMPARE(sent[u"stack"_s].toString(), u"forti"_s);
        QCOMPARE(sent[u"routing"_s].toString(), u"automatic"_s);
        const QJsonObject fields = sent[u"credential"_s][u"fields"_s].toObject();
        QCOMPARE(sent[u"credential"_s][u"source"_s].toString(), u"local"_s);
        QCOMPARE(fields, (QJsonObject{{u"host"_s, u"vpn.example.com"_s}, {u"port"_s, u"10443"_s},
                                      {u"username"_s, u"ana"_s}}));
        // the password never goes in the profile
        QCOMPARE(store.secretPuts.size(), 1);
        QCOMPARE(store.secretPuts[0].id, u"warehouse"_s);
        QCOMPARE(store.secretPuts[0].secrets, (QJsonObject{{u"password"_s, u"s3cret"_s}}));
        QVERIFY(finished.isEmpty());
        emit store.secretsSaved(store.secretPuts[0].token, {{u"ok"_s, true}});
        QCOMPARE(finished.size(), 1);
        QCOMPARE(finished[0][0].toString(), u"warehouse"_s);
        // its program was only now installed: the service is told first
        QVERIFY(!finished[0][1].toBool());
        QCOMPARE(a.step(), Step::Start);

        // a name taken, and an address that lacks its group
        // as on a computer without 1Password: everything is typed here
        store.data[u"onepassword_on"_s] = false;
        a.setData(store.data);
        a.choose(u"cisco"_s);
        a.field(u"name"_s)->setText(u"warehouse"_s);
        a.field(u"address"_s)->setText(u"vpn.example.com"_s);
        a.field(u"username"_s)->setText(u"ana@example.com"_s);
        a.next();
        QCOMPARE(a.problem(), u"There is a connection called warehouse already."_s);
        a.field(u"name"_s)->setText(u"Office"_s);
        a.next();
        QVERIFY(a.problem().contains(u"after the slash"_s));
        a.field(u"address"_s)->setText(u"vpn.example.com/STAFF"_s);
        a.next();
        QCOMPARE(a.step(), Step::Traffic);
        a.traffic()->setCurrent(1);
        a.next();
        emit store.toolsRead(tools);
        const QJsonObject cisco = store.puts.last().first;
        QCOMPARE(cisco[u"server"_s].toString(), u"vpn.example.com"_s);
        QCOMPARE(cisco[u"usergroup"_s].toString(), u"STAFF"_s);
        QCOMPARE(cisco[u"routing"_s].toString(), u"all"_s);
        // no password: nothing to keep, and it connects right away
        QCOMPARE(store.secretPuts.size(), 1);
        QCOMPARE(finished.size(), 2);
        QVERIFY(finished[1][1].toBool());
    }

    void asksBeforeTrustingAServersCertificate()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.resize(1000, 700);
        window.show();
        QSignalSpy connects(&window, &MainWindow::connectRequested);
        const QString digest = u"0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"_s;
        const auto failedWith = [&digest, this](const QString &id) {
            AppState s = m_state;
            ConnectionRow row;
            row.id = id;
            row.name = id;
            row.managed = true;
            row.session = u"failed"_s;
            row.detail = u"the gateway's certificate is not trusted: if this is the right gateway, put %1 in the "
                         "item's trusted_cert field"_s.arg(digest);
            s.profiles.append(row);
            return s;
        };
        // one whose fields are in 1Password is changed there, not here
        window.setState(failedWith(u"acme"_s));
        QVERIFY(window.untrustedCertificate(u"acme"_s).isEmpty());
        QVERIFY(!window.findChild<TrustPrompt *>(u"trustQuestion"_s));

        window.setState(failedWith(u"depot"_s));
        QCOMPARE(window.untrustedCertificate(u"depot"_s), digest);
        auto *box = window.findChild<TrustPrompt *>(u"trustQuestion"_s);
        QVERIFY(box);
        // in groups of four, on two lines, as fingerprints are read out
        QVERIFY(box->fingerprint().startsWith(u"0A1B 2C3D"_s));
        QCOMPARE(box->fingerprint().count(u'\n'), 1);
        // Return does not say yes
        QVERIFY(box->refuseButton()->isDefault() && !box->trustButton()->isDefault());
        shot(box, u"trust-question"_s);
        QVERIFY(store.puts.isEmpty());
        // the same failure seen again asks nothing more
        window.setState(failedWith(u"depot"_s));
        QCOMPARE(window.findChildren<TrustPrompt *>(u"trustQuestion"_s).size(), 1);
        box->trustButton()->click();
        QCOMPARE(store.puts.size(), 1);
        QCOMPARE(store.puts[0].second, u"depot"_s);
        const QJsonObject fields = store.puts[0].first[u"credential"_s][u"fields"_s].toObject();
        QCOMPARE(fields[u"trusted_cert"_s].toString(), digest);
        QCOMPARE(fields[u"host"_s].toString(), u"vpn.depot.example"_s);
        QCOMPARE(connects.size(), 1);
        QCOMPARE(connects[0][0].toString(), u"depot"_s);
    }

    // With 1Password turned on in Settings, the credentials can be an item's.
    void assistantTakesCredentialsFromAnItem()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        QVERIFY(store.data[u"onepassword_on"_s].toBool());
        const QJsonObject tools = FakeStore::fixture(u"tools"_s);
        SetupAssistant a(&store);
        a.setAnimated(false);
        a.resize(720, 620);
        a.setData(store.data);
        a.show();
        using Step = SetupAssistant::Step;

        store.inspection = {{u"ok"_s, true}, {u"name"_s, u"Branch"_s}, {u"server"_s, u"vpn.example.com"_s},
                            {u"needs_auth"_s, true}, {u"missing"_s, QJsonArray{}}};
        a.offerFile(u"/tmp/branch.ovpn"_s);
        QCOMPARE(a.step(), Step::Details);
        // 1Password is the first choice, as in the form: a vault and an item, and nothing to type
        QVERIFY(a.source() && a.usesItem());
        QVERIFY(a.field(u"vault"_s) && a.field(u"item"_s));
        QVERIFY(!a.field(u"username"_s) && !a.field(u"password"_s));
        QCOMPARE(a.field(u"name"_s)->text(), u"Branch"_s);

        // on this computer instead, and back: the name typed stays
        a.field(u"name"_s)->setText(u"Branch office"_s);
        a.source()->setCurrent(1);
        QTRY_VERIFY(a.field(u"username"_s));
        QVERIFY(!a.usesItem() && !a.field(u"vault"_s) && a.field(u"password"_s));
        QCOMPARE(a.field(u"name"_s)->text(), u"Branch office"_s);
        a.source()->setCurrent(0);
        QTRY_VERIFY(a.field(u"vault"_s));
        QCOMPARE(a.field(u"name"_s)->text(), u"Branch office"_s);

        // both names are needed, to go on and to read the item
        a.next();
        QCOMPARE(a.step(), Step::Details);
        QCOMPARE(a.problem(), u"The vault's name is needed."_s);
        a.field(u"vault"_s)->setText(u"Work"_s);
        a.checkButton()->click();
        QCOMPARE(a.problem(), u"The item's name is needed."_s);
        QVERIFY(store.checks.isEmpty());
        a.field(u"item"_s)->setText(u"VPN Branch"_s);

        // reading the item says what it lacks, never what it holds
        a.checkButton()->click();
        QCOMPARE(store.checks.size(), 1);
        const QJsonObject asked = store.checks[0].second;
        QCOMPARE(asked[u"credential"_s].toObject()[u"source"_s].toString(), u"1password"_s);
        QCOMPARE(asked[u"credential"_s].toObject()[u"item"_s].toString(), u"VPN Branch"_s);
        // the configuration is the item's own to hold: no path goes with the profile
        QVERIFY(!asked.contains(u"ovpn_file"_s));
        // a whole profile, id and all: what reads it refuses less
        QVERIFY(asked.contains(u"id"_s) && asked.contains(u"name"_s) && asked.contains(u"stack"_s));
        QVERIFY(!a.checkButton()->isEnabled());
        const auto found = [](const QString &name, const QString &as) {
            return QJsonObject{{u"name"_s, name}, {u"found"_s, as}, {u"required"_s, true}};
        };
        emit store.checked(store.checks[0].first,
                           QJsonObject{{u"ok"_s, true}, {u"title"_s, u"VPN Branch"_s},
                                       {u"fields"_s, QJsonArray{found(u"username"_s, {}),
                                                                found(u"password"_s, u"password"_s)}},
                                       {u"configuration_problem"_s, u"the item has no configuration"_s}});
        QVERIFY(a.checkButton()->isEnabled());
        // the configuration is the one dropped here, so the item need not have it
        QCOMPARE(a.checkNote(), u"VPN Branch was read, but it lacks: username."_s);
        // and one it has already is said to go
        a.checkButton()->click();
        emit store.checked(store.checks.last().first,
                           QJsonObject{{u"ok"_s, true}, {u"title"_s, u"VPN Branch"_s},
                                       {u"fields"_s, QJsonArray{found(u"username"_s, u"username"_s)}},
                                       {u"configurations"_s,
                                        QJsonArray{QJsonObject{{u"name"_s, u"old.ovpn"_s}, {u"size"_s, 9000}}}}});
        QCOMPARE(a.checkNote(), u"VPN Branch was read: it has what this connection needs. The configuration it "
                                "already has is replaced by this one."_s);
        a.checkButton()->click();
        emit store.checked(store.checks[2].first,
                           QJsonObject{{u"ok"_s, true}, {u"title"_s, u"VPN Branch"_s},
                                       {u"fields"_s, QJsonArray{found(u"username"_s, u"username"_s)}}});
        QCOMPARE(a.checkNote(), u"VPN Branch was read: it has what this connection needs."_s);
        a.checkButton()->click();
        emit store.checked(store.checks[3].first, QJsonObject{{u"ok"_s, false}, {u"error"_s, u"no such item"_s}});
        QCOMPARE(a.checkNote(), u"no such item"_s);

        // listed networks are the item's too: nothing to type there
        a.next();
        QCOMPARE(a.step(), Step::Traffic);
        a.traffic()->setCurrent(2);
        a.next();
        QCOMPARE(store.toolReads, 1);
        a.traffic()->setCurrent(0);
        emit store.toolsRead(tools);

        // the configuration goes into the item first: nothing is saved until it is there
        QCOMPARE(store.ovpnStores.size(), 1);
        QCOMPARE(store.ovpnStores[0].path, u"/tmp/branch.ovpn"_s);
        QCOMPARE(store.ovpnStores[0].profile[u"credential"_s].toObject()[u"item"_s].toString(), u"VPN Branch"_s);
        QVERIFY(store.puts.isEmpty() && store.adopted.isEmpty());
        // refused by 1Password: back to where the item is named, with the reason
        emit store.ovpnStored(store.ovpnStores[0].token,
                              QJsonObject{{u"ok"_s, false}, {u"error"_s, u"op: no such item"_s}});
        QCOMPARE(a.step(), Step::Details);
        QCOMPARE(a.problem(), u"The configuration was not stored in the item: op: no such item"_s);
        QVERIFY(store.puts.isEmpty());
        a.next();
        a.next();
        emit store.toolsRead(tools);
        QCOMPARE(store.ovpnStores.size(), 2);
        emit store.ovpnStored(store.ovpnStores[1].token,
                              QJsonObject{{u"ok"_s, true}, {u"name"_s, u"branch.ovpn"_s}, {u"size"_s, 9000}});

        // saved with the item, no copy of the configuration, and no secret kept here
        QCOMPARE(store.puts.size(), 1);
        const QJsonObject saved = store.puts[0].first;
        QCOMPARE(saved[u"name"_s].toString(), u"Branch office"_s);
        QCOMPARE(saved[u"routing"_s].toString(), u"automatic"_s);
        QVERIFY(!saved.contains(u"ovpn_file"_s) && store.adopted.isEmpty());
        const QJsonObject credential = saved[u"credential"_s].toObject();
        QCOMPARE(credential[u"source"_s].toString(), u"1password"_s);
        QCOMPARE(credential[u"vault"_s].toString(), u"Work"_s);
        QCOMPARE(credential[u"item"_s].toString(), u"VPN Branch"_s);
        QVERIFY(!credential.contains(u"fields"_s));
        QVERIFY(store.secretPuts.isEmpty());

        // the address of a Cisco gateway is not the item's: it is still asked
        a.choose(u"cisco"_s);
        QVERIFY(a.usesItem() && a.field(u"address"_s) && a.field(u"vault"_s) && !a.field(u"username"_s));
        // an IPsec one comes whole from the item
        a.restart();
        a.choose(u"ipsec"_s);
        QVERIFY(a.usesItem() && !a.field(u"address"_s) && !a.field(u"psk"_s));
        // and so does a FortiGate one
        a.restart();
        a.choose(u"forti"_s);
        QVERIFY(a.usesItem() && !a.field(u"address"_s) && !a.field(u"password"_s));
        a.field(u"name"_s)->setText(u"Plant"_s);
        a.field(u"vault"_s)->setText(u"Work"_s);
        a.field(u"item"_s)->setText(u"VPN Plant"_s);
        a.next();
        QCOMPARE(a.step(), Step::Traffic);
        a.traffic()->setCurrent(2);
        a.next();
        emit store.toolsRead(tools);
        QCOMPARE(store.puts.size(), 2);
        const QJsonObject plant = store.puts[1].first;
        // "only some networks": the list is the item's, so the profile says nothing
        QVERIFY(!plant.contains(u"routing"_s));
        QCOMPARE(plant[u"stack"_s].toString(), u"forti"_s);
        QCOMPARE(plant[u"credential"_s].toObject()[u"item"_s].toString(), u"VPN Plant"_s);
        QVERIFY(!plant[u"credential"_s].toObject().contains(u"fields"_s));

        // a configuration that asks for no user name has nothing to keep anywhere
        store.inspection = {{u"ok"_s, true}, {u"name"_s, u"Open"_s}, {u"missing"_s, QJsonArray{}}};
        a.restart();
        a.offerFile(u"/tmp/open.ovpn"_s);
        QVERIFY(!a.source() && !a.usesItem() && !a.field(u"vault"_s));
    }

    void assistantWorksFromTheKeyboard()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        SetupAssistant a(&store);
        a.setAnimated(false);
        a.resize(720, 620);
        // as on a computer without 1Password: everything is typed here
        store.data[u"onepassword_on"_s] = false;
        a.setData(store.data);
        a.show();
        QVERIFY(QTest::qWaitForWindowExposed(&a));
        using Step = SetupAssistant::Step;

        // a program's card is a button: the space bar presses it
        QAbstractButton *ipsec = a.kindButton(u"ipsec"_s);
        QCOMPARE(ipsec->focusPolicy(), Qt::StrongFocus);
        QCOMPARE(ipsec->accessibleName(), u"IPsec"_s);
        QTest::keyClick(ipsec, Qt::Key_Space);
        QCOMPARE(a.step(), Step::Details);
        QCOMPARE(a.kind(), u"ipsec"_s);
        QVERIFY(a.field(u"psk"_s));
        // the password is hidden until asked for
        QCOMPARE(a.field(u"password"_s)->edit()->echoMode(), QLineEdit::Password);
        QVERIFY(!a.field(u"password"_s)->edit()->actions().isEmpty());
        a.field(u"password"_s)->edit()->actions().constFirst()->toggle();
        QCOMPARE(a.field(u"password"_s)->edit()->echoMode(), QLineEdit::Normal);

        QTest::keyClicks(a.field(u"name"_s)->edit(), u"Plant"_s);
        QTest::keyClicks(a.field(u"address"_s)->edit(), u"vpn.example.com"_s);
        QTest::keyClicks(a.field(u"username"_s)->edit(), u"ana"_s);
        QTest::keyClicks(a.field(u"password"_s)->edit(), u"pw"_s);
        // Return goes on, and stops at what is missing, saying so by it
        QTest::keyClick(a.field(u"password"_s)->edit(), Qt::Key_Return);
        QCOMPARE(a.step(), Step::Details);
        QCOMPARE(a.problem(), u"The shared key is needed."_s);
        QVERIFY(a.field(u"psk"_s)->hasProblem());
        QTest::keyClicks(a.field(u"psk"_s)->edit(), u"k"_s);
        // typing in it takes the complaint away
        QVERIFY(a.problem().isEmpty() && !a.field(u"psk"_s)->hasProblem());
        QTest::keyClick(a.field(u"psk"_s)->edit(), Qt::Key_Return);
        QCOMPARE(a.step(), Step::Traffic);

        // the arrows move between the choices, as in a group of radio buttons
        Ui::OptionGroup *traffic = a.traffic();
        QCOMPARE(traffic->current(), 0);
        QVERIFY(traffic->card(0)->isCheckable());
        QTest::keyClick(traffic->card(0), Qt::Key_Down);
        QCOMPARE(traffic->current(), 1);
        QTest::keyClick(traffic->card(1), Qt::Key_Down);
        QCOMPARE(traffic->current(), 2);
        QTest::keyClick(traffic->card(2), Qt::Key_Down);
        QCOMPARE(traffic->current(), 0);
        QTest::keyClick(traffic->card(0), Qt::Key_Up);
        QCOMPARE(traffic->current(), 2);
        // pressed again, the chosen one stays chosen
        traffic->card(2)->click();
        QCOMPARE(traffic->current(), 2);

        // Escape leaves, with nothing kept
        QSignalSpy cancelled(&a, &SetupAssistant::cancelled);
        QTest::keyClick(&a, Qt::Key_Escape);
        QCOMPARE(cancelled.size(), 1);
        QCOMPARE(a.step(), Step::Start);
        QCOMPARE(traffic->current(), 0);
        QVERIFY(store.puts.isEmpty());
    }

    // The panel of a Mac sits beside the main window: opening that window from
    // it, or closing it, leaves the panel where it is.
    void quickPanelStaysByTheMainWindow()
    {
        QuickPanel panel;
        if (panel.windowType() == Qt::Popup)
            QSKIP("a popup is gone at the first click in another window");
        panel.setState(m_state);
        panel.popUp(QRect(600, 0, 24, 24));
        QVERIFY(QTest::qWaitForWindowExposed(&panel));
        QSignalSpy opened(&panel, &QuickPanel::openRequested);
        QSignalSpy settings(&panel, &QuickPanel::settingsRequested);
        for (Ui::Button *b : panel.findChildren<Ui::Button *>()) {
            if (b->text() == u"Open TunnelDeck" || b->text() == u"Settings")
                b->click();
        }
        QCOMPARE(opened.size(), 1);
        QCOMPARE(settings.size(), 1);
        QVERIFY(panel.isVisible());

        // the main window closes and the app leaves the Dock, which the system
        // tells as the app no longer being the one in front
        QWidget window;
        window.show();
        QVERIFY(QTest::qWaitForWindowExposed(&window));
        window.close();
        emit qApp->applicationStateChanged(Qt::ApplicationInactive);
        QVERIFY(panel.isVisible());
        // the person turning to another app is another matter
        emit qApp->applicationStateChanged(Qt::ApplicationInactive);
        QVERIFY(!panel.isVisible());
    }

    // What the eye checks of the assistant, in the window: TD_SHOTS.
    void authenticatorCode()
    {
        using Kind = CodeEntry::Kind;
        QVERIFY(CodeEntry::acceptable(u"123456"_s, Kind::Authenticator));
        QVERIFY(CodeEntry::acceptable(u"12345678"_s, Kind::Authenticator));
        for (const QString &bad : {u"12345"_s, u"123456789"_s, u"12345a"_s, u"１２３４５６"_s})
            QVERIFY2(!CodeEntry::acceptable(bad, Kind::Authenticator), qPrintable(bad));

        const qint64 now = QDateTime::currentSecsSinceEpoch();
        AppState state = m_state;
        state.profiles[5].codeUntil = now + 120;
        state.profiles[5].codeKind = u"totp"_s;
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.resize(1000, 700);
        QSignalSpy answered(&window, &MainWindow::codeAnswered);
        window.setState(state);
        QCOMPARE(window.page()->row().id, u"yard"_s);
        CodeEntry *entry = window.page()->codeEntry();
        QVERIFY(entry->isVisible());
        // the label, outside the field, names where the code comes from
        QCOMPARE(entry->label()->text(), u"Code from your authenticator app"_s);
        QCOMPARE(entry->field()->accessibleName(), entry->label()->text());
        QVERIFY(entry->said()->isHidden());
        bool named = false;
        for (auto *l : window.page()->findChildren<QLabel *>())
            named |= l->isVisible() && l->text() == u"Yard asks for the code from your authenticator app"_s;
        QVERIFY(named);

        // digits only, and nothing to send before the six of them
        QTest::keyClicks(entry->field(), u"12a 345"_s);
        QCOMPARE(entry->field()->text(), u"12345"_s);
        QVERIFY(!entry->sendButton()->isEnabled());
        QTest::keyClick(entry->field(), Qt::Key_Return);
        QCOMPARE(answered.size(), 0);
        shot(&window, u"window-authenticator"_s);
        QTest::keyClicks(entry->field(), u"6"_s);
        QVERIFY(entry->sendButton()->isEnabled());
        QTest::keyClick(entry->field(), Qt::Key_Return);
        QCOMPARE(answered.size(), 1);
        QCOMPARE(answered[0][1].toString(), u"123456"_s);

        // turned down: said where the next one is typed, in the gateway's words
        state.profiles[5].codeUntil = now + 240;
        state.profiles[5].codePrompt = u"Incorrect code"_s;
        window.setState(state);
        QVERIFY(entry->turnedDown() && !entry->sent());
        QVERIFY(entry->field()->text().isEmpty() && entry->field()->isEnabled());
        QVERIFY(entry->said()->isVisible());
        QCOMPARE(entry->said()->text(), u"That code was not accepted: Incorrect code"_s);
        shot(&window, u"window-authenticator-refused"_s);

        // what is not a code of the app stays out, and one that is goes at once
        QGuiApplication::clipboard()->setText(u"AB12CD"_s);
        entry->pasteButton()->click();
        QVERIFY(entry->field()->text().isEmpty());
        QCOMPARE(answered.size(), 1);
        QGuiApplication::clipboard()->setText(u" 654 321 "_s);
        entry->pasteButton()->click();
        QCOMPARE(answered.size(), 2);
        QCOMPARE(answered[1][1].toString(), u"654321"_s);

        // another connection's request, of the other kind, is its own
        state.profiles[5].codeUntil = now + 360;
        state.profiles[5].codeKind.clear();
        state.profiles[5].codePrompt.clear();
        window.setState(state);
        QCOMPARE(entry->label()->text(), u"One-time code"_s);
        QTest::keyClicks(entry->field(), u"AB12"_s);
        QVERIFY(entry->sendButton()->isEnabled());

        // and the service's words reach it
        const QJsonObject asked{{u"state"_s, u"needs_code"_s}, {u"until"_s, 5}, {u"kind"_s, u"totp"_s},
                                {u"prompt"_s, u" Enter  the\ncode "_s}};
        const QJsonObject profile{{u"id"_s, u"gate"_s}, {u"name"_s, u"Gate"_s}, {u"stack"_s, u"sonicwall"_s},
                                  {u"state"_s, u"managed"_s}, {u"session"_s, asked}};
        const QJsonObject whole{{u"service"_s, QJsonObject{{u"state"_s, u"running"_s}}},
                                {u"profiles"_s, QJsonArray{profile}}};
        const auto read = AppState::fromJson(QJsonDocument(whole).toJson());
        QVERIFY(read && read->profiles.size() == 1);
        QCOMPARE(read->profiles[0].codeKind, u"totp"_s);
        QCOMPARE(read->profiles[0].codePrompt, u"Enter the code"_s);
        QVERIFY(read->profiles[0].needsCode());
    }

    void authenticatorCodeLooks()
    {
        if (qEnvironmentVariableIsEmpty("TD_SHOTS"))
            QSKIP("only draws pictures: set TD_SHOTS");
        const QPalette before = QApplication::palette();
        const auto restore = qScopeGuard([&before] {
            QApplication::setPalette(before);
            Translations::uninstall();
            QLocale::setDefault(QLocale(QLocale::English, QLocale::UnitedStates));
        });
        QVERIFY(Translations::install(QLocale(QLocale::Portuguese, QLocale::Brazil)));
        QLocale::setDefault(QLocale(QLocale::Portuguese, QLocale::Brazil));
        for (const bool dark : {false, true}) {
            QPalette palette = Theme::palette(dark);
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
            palette.setColor(QPalette::Accent, palette.color(QPalette::Highlight));
#endif
            QApplication::setPalette(palette);
            const QString tail = dark ? u"-escuro"_s : u"-claro"_s;
            const qint64 now = QDateTime::currentSecsSinceEpoch();
            AppState state = m_state;
            state.profiles[5].codeUntil = now + 75;
            state.profiles[5].codeKind = u"totp"_s;
            FakeStore store;
            store.data = FakeStore::fixture(u"editable"_s);
            store.data[u"onepassword_on"_s] = false;
            MainWindow window(&store);
            window.resize(1040, 700);
            window.setState(state);
            window.show();
            CodeEntry *entry = window.page()->codeEntry();
            shot(&window, u"codigo-1-vazio"_s + tail);
            QTest::keyClicks(entry->field(), u"123"_s);
            shot(&window, u"codigo-2-digitando"_s + tail);
            QTest::keyClicks(entry->field(), u"456"_s);
            shot(&window, u"codigo-3-completo"_s + tail);
            entry->sendButton()->click();
            window.setState(state);
            shot(&window, u"codigo-4-enviado"_s + tail);
            state.profiles[5].codeUntil = now + 110;
            state.profiles[5].codePrompt = u"Incorrect code"_s;
            window.setState(state);
            shot(&window, u"codigo-5-recusado"_s + tail);

            window.showAssistant();
            SetupAssistant *a = window.assistant();
            a->setAnimated(false);
            shot(&window, u"sonicwall-1-inicio"_s + tail);
            a->choose(u"sonicwall"_s);
            a->field(u"name"_s)->setText(u"Matriz"_s);
            a->field(u"address"_s)->setText(u"vpn.example.com"_s);
            a->field(u"username"_s)->setText(u"ana"_s);
            a->field(u"password"_s)->setText(u"s3cret"_s);
            shot(&window, u"sonicwall-2-dados"_s + tail);
            a->next();
            shot(&window, u"sonicwall-2-dados-erro"_s + tail);
        }
    }

    void assistantAddsASonicWall()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        store.data[u"onepassword_on"_s] = false;
        SetupAssistant a(&store);
        a.setAnimated(false);
        a.resize(720, 620);
        a.setData(store.data);
        a.show();
        using Step = SetupAssistant::Step;
        a.kindButton(u"sonicwall"_s)->click();
        QCOMPARE(a.step(), Step::Details);
        a.field(u"name"_s)->setText(u"Harbor"_s);
        a.field(u"address"_s)->setText(u"https://vpn.example.com:4433"_s);
        a.field(u"username"_s)->setText(u"ana"_s);
        a.field(u"password"_s)->setText(u"s3cret"_s);
        a.next();
        QCOMPARE(a.step(), Step::Details);
        QCOMPARE(a.problem(), u"The domain is needed."_s);
        QVERIFY(a.field(u"domain"_s)->hasProblem());
        a.field(u"domain"_s)->setText(u"LocalDomain"_s);
        a.next();
        QCOMPARE(a.step(), Step::Traffic);
        a.next();
        // pppd is the system's: there is nothing to prepare
        const QJsonObject tools = FakeStore::fixture(u"tools"_s);
        emit store.toolsRead(tools);
        QCOMPARE(store.puts.size(), 1);
        const QJsonObject saved = store.puts[0].first;
        QCOMPARE(saved[u"stack"_s].toString(), u"sonicwall"_s);
        QCOMPARE(saved[u"routing"_s].toString(), u"automatic"_s);
        const QJsonObject fields = saved[u"credential"_s].toObject()[u"fields"_s].toObject();
        QCOMPARE(fields[u"host"_s].toString(), u"vpn.example.com"_s);
        QCOMPARE(fields[u"port"_s].toString(), u"4433"_s);
        QCOMPARE(fields[u"username"_s].toString(), u"ana"_s);
        QCOMPARE(fields[u"domain"_s].toString(), u"LocalDomain"_s);
        QVERIFY(!fields.contains(u"password"_s));
        QCOMPARE(SetupAssistant::package(u"sonicwall"_s), u"ppp"_s);

        // with 1Password the item has it all, the code too
        store.data[u"onepassword_on"_s] = true;
        a.restart();
        a.setData(store.data);
        a.choose(u"sonicwall"_s);
        QVERIFY(a.usesItem() && !a.field(u"address"_s) && !a.field(u"domain"_s));
    }

    void assistantLooks()
    {
        if (qEnvironmentVariableIsEmpty("TD_SHOTS"))
            QSKIP("only draws pictures: set TD_SHOTS");
        const QPalette before = QApplication::palette();
        const auto restore = qScopeGuard([&before] {
            QApplication::setPalette(before);
            Translations::uninstall();
            QLocale::setDefault(QLocale(QLocale::English, QLocale::UnitedStates));
        });
        QVERIFY(Translations::install(QLocale(QLocale::Portuguese, QLocale::Brazil)));
        QLocale::setDefault(QLocale(QLocale::Portuguese, QLocale::Brazil));
        for (const bool dark : {false, true}) {
            QPalette palette = Theme::palette(dark);
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
            palette.setColor(QPalette::Accent, palette.color(QPalette::Highlight));
#endif
            QApplication::setPalette(palette);
            const QString tail = dark ? u"-escuro"_s : u"-claro"_s;
            FakeStore store;
            store.data = FakeStore::fixture(u"editable"_s);
            store.data[u"onepassword_on"_s] = false;
            MainWindow window(&store);
            window.resize(1040, 700);
            window.setState(m_state);
            window.show();
            window.showAssistant();
            SetupAssistant *a = window.assistant();
            a->setAnimated(false);
            shot(&window, u"1-inicio"_s + tail);

            // with 1Password turned on: the item in place of what would be typed
            QJsonObject with = store.data;
            with[u"onepassword_on"_s] = true;
            a->setData(with);
            store.inspection = {{u"ok"_s, true}, {u"name"_s, u"Filial"_s}, {u"server"_s, u"vpn.example.com"_s},
                                {u"needs_auth"_s, true}, {u"missing"_s, QJsonArray{}}};
            window.openFile(u"/tmp/filial.ovpn"_s);
            a->field(u"vault"_s)->setText(u"Trabalho"_s);
            a->field(u"item"_s)->setText(u"VPN Filial"_s);
            shot(&window, u"2-ovpn-1password"_s + tail);
            a->checkButton()->click();
            emit store.checked(store.checks.last().first,
                               QJsonObject{{u"ok"_s, true}, {u"title"_s, u"VPN Filial"_s},
                                           {u"fields"_s, QJsonArray{}}});
            shot(&window, u"2-ovpn-1password-lido"_s + tail);
            a->source()->setCurrent(1);
            QTest::qWait(20);
            shot(&window, u"2-ovpn-1password-local"_s + tail);
            a->restart();
            a->choose(u"ipsec"_s);
            a->field(u"name"_s)->setText(u"Matriz"_s);
            a->field(u"vault"_s)->setText(u"Trabalho"_s);
            a->field(u"item"_s)->setText(u"VPN Matriz"_s);
            a->next();
            a->traffic()->setCurrent(2);
            shot(&window, u"3-trafego-1password"_s + tail);
            a->restart();
            a->setData(store.data);

            a->choose(u"forti"_s);
            a->field(u"name"_s)->setText(u"Matriz"_s);
            a->field(u"address"_s)->setText(u"vpn.example.com"_s);
            a->field(u"username"_s)->setText(u"ana"_s);
            shot(&window, u"2-dados"_s + tail);
            a->next();
            shot(&window, u"2-dados-erro"_s + tail);
            a->field(u"password"_s)->setText(u"s3cret"_s);
            a->next();
            shot(&window, u"3-trafego"_s + tail);
            a->traffic()->setCurrent(2);
            shot(&window, u"3-trafego-redes"_s + tail);
            a->next();
            shot(&window, u"3-trafego-erro"_s + tail);
            a->traffic()->setCurrent(0);
            a->next();
            QJsonObject tools = FakeStore::fixture(u"tools"_s);
            QJsonArray list = tools[u"tools"_s].toArray();
            list.append(QJsonObject{{u"name"_s, u"openconnect"_s},
                                    {u"stacks"_s, QJsonArray{u"forti"_s, u"cisco"_s}},
                                    {u"path"_s, QJsonValue::Null}});
            tools[u"tools"_s] = list;
            emit store.toolsRead(tools);
            shot(&window, u"4-programa"_s + tail);

            a->restart();
            store.inspection = {{u"ok"_s, true}, {u"name"_s, u"Filial"_s}, {u"server"_s, u"vpn.example.com"_s},
                                {u"needs_auth"_s, true}, {u"has_credentials"_s, true},
                                {u"embedded"_s, QJsonArray{u"ca.crt"_s, u"ta.key"_s}}, {u"missing"_s, QJsonArray{}}};
            window.openFile(u"/tmp/filial.ovpn"_s);
            shot(&window, u"2-ovpn"_s + tail);
            store.inspection = {{u"ok"_s, true}, {u"name"_s, u"Filial"_s}, {u"server"_s, u"vpn.example.com"_s},
                                {u"missing"_s, QJsonArray{u"ca.crt"_s}}};
            a->restart();
            window.openFile(u"/tmp/filial.ovpn"_s);
            shot(&window, u"2-ovpn-falta"_s + tail);
            a->restart();

            // the first time: an invitation in place of a blank page
            AppState nothing = m_state;
            nothing.profiles.clear();
            nothing.unmatched.clear();
            FakeStore blank;
            blank.data = FakeStore::fixture(u"editable"_s);
            MainWindow first(&blank);
            first.resize(1040, 700);
            first.setState(nothing);
            first.show();
            shot(&first, u"0-primeira-vez"_s + tail);

            const QString digest = u"0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"_s;
            TrustPrompt trust(u"Matriz"_s, digest, nullptr);
            trust.show();
            shot(&trust, u"5-certificado"_s + tail);
        }
    }

    void assistantTakesInAConfiguration()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        SetupAssistant a(&store);
        a.setAnimated(false);
        a.resize(720, 620);
        // as on a computer without 1Password: everything is typed here
        store.data[u"onepassword_on"_s] = false;
        a.setData(store.data);
        a.show();
        using Step = SetupAssistant::Step;

        // one that lacks a file it names goes no further
        store.inspection = {{u"ok"_s, true}, {u"name"_s, u"Office"_s}, {u"server"_s, u"vpn.example.com"_s},
                            {u"missing"_s, QJsonArray{u"ca.crt"_s}},
                            {u"problem"_s, u"line 4: ca is not allowed: files are not read"_s}};
        a.offerFile(u"/tmp/office.ovpn"_s);
        QCOMPARE(a.step(), Step::Details);
        QVERIFY(a.problem().contains(u"ca.crt"_s));
        QVERIFY(!a.continueButton()->isEnabled());
        a.next();
        QCOMPARE(a.step(), Step::Details);
        a.back();
        QCOMPARE(a.step(), Step::Start);

        store.inspection = {{u"ok"_s, true}, {u"name"_s, u"Office"_s}, {u"server"_s, u"vpn.example.com"_s},
                            {u"needs_auth"_s, true}, {u"has_credentials"_s, true},
                            {u"embedded"_s, QJsonArray{u"ca.crt"_s}}, {u"missing"_s, QJsonArray{}}};
        a.offerFile(u"/tmp/office.ovpn"_s);
        QCOMPARE(a.kind(), u"openvpn"_s);
        QCOMPARE(a.field(u"name"_s)->text(), u"Office"_s);
        QVERIFY(a.note().contains(u"vpn.example.com"_s) && a.note().contains(u"not used"_s));
        QVERIFY(a.problem().isEmpty() && a.continueButton()->isEnabled());
        shot(&a, u"assistant-ovpn"_s);
        a.field(u"username"_s)->setText(u"ana"_s);
        a.field(u"password"_s)->setText(u"pw"_s);
        a.next();
        // only some networks: they have to be listed
        a.traffic()->setCurrent(2);
        a.next();
        QVERIFY(a.problem().contains(u"at least one network"_s));
        QCOMPARE(store.toolReads, 0);
        a.traffic()->setCurrent(0);
        a.next();
        emit store.toolsRead(FakeStore::fixture(u"tools"_s));
        QCOMPARE(store.adopted, QStringList{u"/tmp/office.ovpn"_s});
        const QJsonObject sent = store.puts.last().first;
        QCOMPARE(sent[u"stack"_s].toString(), u"openvpn"_s);
        // the copy TunnelDeck keeps, not the file that was dropped
        QCOMPARE(sent[u"ovpn_file"_s].toString(), u"/kept/0a1b.ovpn"_s);
        QCOMPARE(sent[u"routing"_s].toString(), u"automatic"_s);
        QCOMPARE(sent[u"credential"_s][u"fields"_s].toObject(), (QJsonObject{{u"username"_s, u"ana"_s}}));

        // the window: Command-N is the assistant, which leads to the form
        MainWindow window(&store);
        window.resize(1000, 700);
        window.show();
        window.showAssistant();
        QCOMPARE(window.view(), MainWindow::View::Assistant);
        window.assistant()->manualButton()->click();
        QCOMPARE(window.view(), MainWindow::View::New);
        window.openFile(u"/tmp/office.ovpn"_s);
        QCOMPARE(window.view(), MainWindow::View::Assistant);
        QCOMPARE(window.assistant()->step(), Step::Details);
    }

    void profileFormEdits()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        QVERIFY(store.data[u"ok"_s].toBool());
        ProfileForm form(&store);
        form.resize(720, 680);
        form.setData(store.data);
        form.show();
        QVERIFY(form.current().isEmpty());
        QVERIFY(!form.saveButton()->isEnabled());
        QVERIFY(form.showProfile(u"head-office"_s));
        QCOMPARE(form.field(u"server"_s)->text(), u"vpn.example.com"_s);
        QCOMPARE(form.field(u"alias:routes"_s)->text(), u"subnet"_s);
        QVERIFY(!form.field(u"ike"_s));
        QVERIFY(!form.isDirty());
        QVERIFY(!form.saveButton()->isEnabled());
        shot(&form, u"form-cisco"_s);

        QVERIFY(form.showProfile(u"acme"_s));
        QCOMPARE(form.field(u"account"_s)->text(), u"acme"_s);
        QCOMPARE(form.field(u"alias:port"_s)->text(), u"porta"_s);
        form.field(u"name"_s)->edit()->end(false);
        QTest::keyClicks(form.field(u"name"_s)->edit(), u" Corp"_s);
        QVERIFY(form.isDirty());
        QVERIFY(form.saveButton()->isEnabled());
        QLineEdit *port = form.field(u"alias:port"_s)->edit();
        port->selectAll();
        QTest::keyClick(port, Qt::Key_Backspace);
        form.primarySwitch()->click();
        QVERIFY(!form.followSwitch()->isChecked());
        form.followSwitch()->click();
        QSignalSpy saved(&form, &ProfileForm::saved);
        QVERIFY(form.save());
        QCOMPARE(saved.size(), 1);
        QCOMPARE(store.puts.size(), 1);
        const auto [sent, replacing] = store.puts[0];
        QCOMPARE(replacing, u"acme"_s);
        QCOMPARE(sent[u"name"_s].toString(), u"Acme Corp"_s);
        QVERIFY(sent[u"primary"_s].toBool());
        QCOMPARE(sent[u"routing"_s].toString(), u"automatic"_s);
        QVERIFY(!sent.contains(u"aliases"_s));
        QCOMPARE(sent[u"stack"_s].toString(), u"forti"_s);
        const QJsonObject cred = sent[u"credential"_s].toObject();
        QCOMPARE(cred[u"account"_s].toString(), u"acme"_s);
        QCOMPARE(cred[u"item"_s].toString(), u"VPN Acme"_s);
        QCOMPARE(form.status(), u"Saved."_s);
        QCOMPARE(form.current(), u"acme"_s);
        QCOMPARE(form.field(u"name"_s)->text(), u"Acme Corp"_s);
        QVERIFY(!form.isDirty());

        // what the form does not show stays, as the profile had it
        QVERIFY(form.showProfile(u"head-office"_s));
        form.field(u"usergroup"_s)->edit()->end(false);
        QTest::keyClicks(form.field(u"usergroup"_s)->edit(), u"2"_s);
        QVERIFY(form.save());
        QCOMPARE(store.puts.last().first[u"saml_engine"_s].toString(), u"native"_s);
        // and a profile that lists its networks says nothing of it
        QVERIFY(!store.puts.last().first.contains(u"routing"_s));
        QCOMPARE(store.puts.last().first[u"usergroup"_s].toString(), u"STAFF2"_s);

        // a profile gone from the file is no longer shown
        QVERIFY(!form.showProfile(u"gone"_s));
        QVERIFY(form.current().isEmpty());
        QVERIFY(!form.field(u"name"_s));
    }

    void profileFormKeepsItUp()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        ProfileForm form(&store);
        form.resize(720, 1400);
        form.setData(store.data);
        form.show();
        QVERIFY(form.showProfile(u"acme"_s));
        KeepUpEditor *keep = form.keepUpEditor();
        QVERIFY(keep);
        QVERIFY(!keep->onSwitch()->isChecked());
        QVERIFY(!keep->fromEdit()->isEnabled());
        QVERIFY(!form.draft().contains(u"keep_up"_s));

        // a working day, to begin with
        keep->onSwitch()->click();
        QVERIFY(form.isDirty());
        QVERIFY(keep->fromEdit()->isEnabled());
        QCOMPARE(form.draft()[u"keep_up"_s].toObject(),
                 (QJsonObject{{u"from"_s, u"08:00"_s}, {u"to"_s, u"18:00"_s}, {u"days"_s, QJsonArray{1, 2, 3, 4, 5}}}));

        // the night from Sunday to Thursday, connected as it begins
        keep->fromEdit()->setTime(QTime(22, 0));
        keep->toEdit()->setTime(QTime(6, 30));
        keep->dayButton(5)->click();
        keep->dayButton(7)->click();
        keep->atStartSwitch()->click();
        const QJsonObject night{{u"from"_s, u"22:00"_s},
                                {u"to"_s, u"06:30"_s},
                                {u"days"_s, QJsonArray{1, 2, 3, 4, 7}},
                                {u"connect_at_start"_s, true}};
        QCOMPARE(form.draft()[u"keep_up"_s].toObject(), night);
        shot(&form, u"form-keep-up"_s);
        QVERIFY(form.save());
        QCOMPARE(store.puts.last().first[u"keep_up"_s].toObject(), night);

        // as it was saved
        QVERIFY(form.showProfile(u"acme"_s));
        QCOMPARE(form.keepUpEditor()->value(), night);
        QVERIFY(!form.isDirty());

        // off: none in the file
        form.keepUpEditor()->onSwitch()->click();
        QVERIFY(!form.draft().contains(u"keep_up"_s));
        QVERIFY(form.isDirty());
    }

    void mainWindowKeepsItUp()
    {
        FakeStore store;
        MainWindow window(&store);
        window.resize(1000, 700);
        const qint64 now = QDateTime::currentSecsSinceEpoch();
        // the one that failed, on its way back
        AppState state = m_state;
        ConnectionRow &row = state.profiles[4];
        const QString id = row.id;
        KeepUpInfo &keep = row.keepUp;
        keep.has = true;
        keep.from = u"08:00"_s;
        keep.to = u"18:00"_s;
        keep.days = u"Mon, Tue, Wed, Thu, Fri"_s;
        keep.phase = KeepUpInfo::Phase::Waiting;
        keep.attempt = 1;
        keep.attempts = 3;
        keep.next = now + 45;
        keep.droppedAt = now - 70;
        keep.why = u"openvpn stopped"_s;
        window.setState(state);
        window.showConnection(id);
        ConnectionPage *page = window.page();
        QCOMPARE(page->row().id, id);
        QVERIFY(!page->keepUpChip()->isHidden());
        QCOMPARE(page->keepUpChip()->text(), u"08:00 to 18:00"_s);
        QVERIFY(page->keepUpChip()->toolTip().contains(u"Mon, Tue"_s));
        QVERIFY2(page->noteTitle().startsWith(u"Dropped at "_s), qPrintable(page->noteTitle()));
        QVERIFY2(page->noteText().contains(u"Attempt 2 of 3 in "_s), qPrintable(page->noteText()));
        QVERIFY(page->noteText().contains(u"The last attempt failed: openvpn stopped"_s));
        QCOMPARE(Describe::brief(row, now), u"Reconnecting…"_s);
        QSignalSpy stopped(&window, &MainWindow::keepUpStopped);
        QVERIFY(!page->stopKeepUpButton()->isHidden());
        shot(&window, u"window-keep-up"_s);
        page->stopKeepUpButton()->click();
        QCOMPARE(stopped.size(), 1);
        QCOMPARE(stopped[0][0].toString(), id);

        // given up: why, and no button to stop what is over
        keep.phase = KeepUpInfo::Phase::GaveUp;
        keep.refused = true;
        keep.why = u"the server refused the username or password"_s;
        window.setState(state);
        QCOMPARE(page->noteTitle(), u"It stays disconnected"_s);
        QVERIFY(page->noteText().contains(u"refused the credentials"_s));
        QVERIFY(page->stopKeepUpButton()->isHidden());
        shot(&window, u"window-keep-up-gave-up"_s);

        // without hours, no chip
        window.setState(m_state);
        QVERIFY(page->keepUpChip()->isHidden());
    }

    void profileFormRefusesAField()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        ProfileForm form(&store);
        form.resize(720, 680);
        form.setData(store.data);
        form.show();
        QVERIFY(form.showProfile(u"head-office"_s));
        form.field(u"server"_s)->edit()->end(false);
        QTest::keyClicks(form.field(u"server"_s)->edit(), u"/x"_s);
        store.refusal = {{u"ok"_s, false}, {u"field"_s, u"server"_s}, {u"error"_s, u"invalid host: \"vpn.example.com/x\""_s}};
        QVERIFY(!form.save());
        QVERIFY(form.field(u"server"_s)->hasProblem());
        QCOMPARE(form.status(), u"Not saved: see the field in red."_s);
        QVERIFY(form.isDirty());
        shot(&form, u"form-refused"_s);
        // typing again puts it right
        QTest::keyClick(form.field(u"server"_s)->edit(), Qt::Key_Backspace);
        QVERIFY(!form.field(u"server"_s)->hasProblem());

        // a refusal without a field of its own is said below
        store.refusal = {{u"ok"_s, false}, {u"error"_s, u"something new"_s}};
        QVERIFY(!form.save());
        QCOMPARE(form.status(), u"Not saved: something new"_s);

        // the browser's own name is an empty one
        Ui::Switch *own = nullptr;
        for (Ui::Switch *sw : form.findChildren<Ui::Switch *>()) {
            if (sw->accessibleName() == u"Use the browser's own")
                own = sw;
        }
        QVERIFY(own);
        own->click();
        QVERIFY(!form.field(u"web_user_agent"_s)->isEnabled());
        QCOMPARE(form.draft()[u"web_user_agent"_s], QJsonValue(u""_s));
        own->click();
        QVERIFY(!form.draft().contains(u"web_user_agent"_s));

        form.discard();
        QVERIFY(!form.isDirty());
        QCOMPARE(form.field(u"server"_s)->text(), u"vpn.example.com"_s);
        QCOMPARE(store.puts.size(), 2);
    }

    void profileFormAdds()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        ProfileForm form(&store);
        form.resize(720, 680);
        form.setData(store.data);
        form.show();
        form.startNew(u"ipsec"_s);
        QVERIFY(form.isDrafting());
        QVERIFY(form.current().isEmpty());
        QVERIFY(form.field(u"ike"_s));
        QVERIFY(!form.field(u"server"_s));
        QVERIFY(form.removeButton()->isHidden());
        QCOMPARE(form.saveButton()->text(), u"Add"_s);
        QTest::keyClicks(form.field(u"name"_s)->edit(), u"New Lab"_s);
        QTest::keyClicks(form.field(u"vault"_s)->edit(), u"Work"_s);
        QTest::keyClicks(form.field(u"item"_s)->edit(), u"VPN New Lab"_s);
        // another kind keeps what was typed
        form.stackChoice()->setCurrent(3);
        QTRY_VERIFY(form.field(u"server"_s));
        QCOMPARE(form.field(u"name"_s)->text(), u"New Lab"_s);
        QCOMPARE(form.field(u"item"_s)->text(), u"VPN New Lab"_s);
        shot(&form, u"form-new"_s);
        form.stackChoice()->setCurrent(2);
        QTRY_VERIFY(form.field(u"ike"_s));
        QTest::keyClicks(form.field(u"ike"_s)->edit(), u"aes256-sha256-modp2048"_s);
        QTest::keyClicks(form.field(u"esp"_s)->edit(), u"aes256-sha256"_s);
        QTest::keyClicks(form.field(u"alias:psk"_s)->edit(), u"shared"_s);
        QCOMPARE(form.ikeVersion()->current(), 0);
        form.ikeVersion()->setCurrent(1);
        shot(&form, u"form-ipsec"_s);
        QVERIFY(form.save());
        const auto [sent, replacing] = store.puts.last();
        QVERIFY(replacing.isEmpty());
        QCOMPARE(sent[u"id"_s].toString(), u""_s);
        QCOMPARE(sent[u"stack"_s].toString(), u"ipsec"_s);
        QCOMPARE(sent[u"ike"_s].toString(), u"aes256-sha256-modp2048"_s);
        QCOMPARE(sent[u"ike_version"_s].toInt(), 2);
        QCOMPARE(sent[u"aliases"_s].toObject()[u"psk"_s].toString(), u"shared"_s);
        QVERIFY(!sent.contains(u"server"_s));
        QVERIFY(!form.isDrafting());
        QCOMPARE(form.current(), u"new-lab"_s);

        // a draft given up leaves nothing shown, for the window to go back
        QSignalSpy cancelled(&form, &ProfileForm::cancelled);
        form.startNew();
        form.discard();
        QCOMPARE(cancelled.size(), 1);
        QVERIFY(!form.isDrafting());
        QVERIFY(form.current().isEmpty());

        // a connection up is not removed
        QVERIFY(form.showProfile(u"new-lab"_s));
        form.setBusy({u"new-lab"_s});
        QVERIFY(!form.removeButton()->isEnabled());
        form.setBusy({});
        // removing asks first: the store is told only after
        QSignalSpy removed(&form, &ProfileForm::removed);
        answer(QMessageBox::Cancel);
        form.removeCurrent();
        QVERIFY(store.removed.isEmpty());
        answerDestructive();
        form.removeCurrent();
        QCOMPARE(store.removed, QStringList{u"new-lab"_s});
        QCOMPARE(removed.size(), 1);
        QVERIFY(form.current().isEmpty());
    }

    // scrolls a form to its OpenVPN section, for a picture of it
    static void showStoreButton(ProfileForm *form)
    {
        if (!form->storeButton())
            return;
        QScrollArea *scroll = nullptr;
        for (QScrollArea *area : form->findChildren<QScrollArea *>()) {
            if (area->widget() && area->widget()->isAncestorOf(form->storeButton()))
                scroll = area;
        }
        if (!scroll)
            return;
        // what was just shown is laid out over a few turns
        QTest::qWait(50);
        for (int i = 0; i < 3; ++i) {
            QCoreApplication::sendPostedEvents();
            QCoreApplication::processEvents();
        }
        const int y = form->storeButton()->mapTo(scroll->widget(), QPoint(0, 0)).y();
        scroll->verticalScrollBar()->setValue(qMax(0, y - 220));
        QCoreApplication::processEvents();
    }

    void profileFormKeepsTheConfigurationInTheItem()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        ProfileForm form(&store);
        form.resize(720, 680);
        form.setData(store.data);
        form.show();
        // an OpenVPN connection of a 1Password item names no file: it says what the item has
        QVERIFY(form.showProfile(u"branch"_s));
        QVERIFY(!form.field(u"ovpn_file"_s) && form.storeButton());
        QCOMPARE(form.storeButton()->text(), u"Store in 1Password…"_s);
        QCOMPARE(form.configurationText(), u"Read the item to see whether it has one, or store one now."_s);
        QVERIFY(!form.draft().contains(u"ovpn_file"_s));

        const auto look = [&](const QJsonArray &attached, const QString &problem) {
            form.check();
            emit store.checked(store.checks.last().first,
                               QJsonObject{{u"ok"_s, true}, {u"title"_s, u"VPN Branch"_s}, {u"fields"_s, QJsonArray{}},
                                           {u"configurations"_s, attached},
                                           {u"configuration_problem"_s, problem.isEmpty() ? QJsonValue() : problem}});
        };
        const auto file = [](const QString &name) { return QJsonObject{{u"name"_s, name}, {u"size"_s, 9216}}; };
        // none yet: the look says so, here and as what stops the connection
        look({}, u"the item has no OpenVPN configuration attached: store one from the connection's settings"_s);
        QCOMPARE(form.configurationText(), u"The item has no configuration yet: store one to connect."_s);
        QVERIFY(form.checkText().startsWith(u"VPN Branch was read, but it would not connect: "_s));
        QCOMPARE(form.storeButton()->text(), u"Store in 1Password…"_s);
        showStoreButton(&form);
        shot(&form, u"form-ovpn-none"_s);
        // more than one: never a choice
        look({file(u"a.ovpn"_s), file(u"b.ovpn"_s)},
             u"the item has more than one OpenVPN configuration attached (a.ovpn, b.ovpn): leave only one"_s);
        QVERIFY(form.configurationText().contains(u"a.ovpn, b.ovpn"_s));
        QCOMPARE(form.storeButton()->text(), u"Replace…"_s);
        // the one it reads
        look({file(u"branch.ovpn"_s)}, {});
        QCOMPARE(form.configurationText(), u"In the item: branch.ovpn (9 KB)"_s);
        QVERIFY(form.checkText().startsWith(u"VPN Branch was read: "_s));
        showStoreButton(&form);
        shot(&form, u"form-ovpn-kept"_s);

        // storing one: read first, and refused here when it would not connect
        store.inspection = {{u"ok"_s, false}, {u"error"_s, u"/tmp/gone.ovpn could not be read"_s}};
        form.storeConfiguration(u"/tmp/gone.ovpn"_s, true);
        QCOMPARE(form.configurationText(), u"/tmp/gone.ovpn could not be read"_s);
        store.inspection = {{u"ok"_s, true}, {u"missing"_s, QJsonArray{u"ca.crt"_s, u"ta.key"_s}}};
        form.storeConfiguration(u"/tmp/new.ovpn"_s, true);
        QVERIFY(form.configurationText().contains(u"not in its folder (ca.crt, ta.key)"_s));
        store.inspection = {{u"ok"_s, true}, {u"missing"_s, QJsonArray{}}, {u"problem"_s, u"no \"dev tun\""_s}};
        form.storeConfiguration(u"/tmp/new.ovpn"_s, true);
        QVERIFY(form.configurationText().startsWith(u"Not stored: it would not connect."_s));
        QVERIFY(store.ovpnStores.isEmpty());

        // one that would: it goes with the item as the form names it, saved or not
        store.inspection = {{u"ok"_s, true}, {u"server"_s, u"vpn.example.com"_s}, {u"missing"_s, QJsonArray{}}};
        form.field(u"item"_s)->setText(u"VPN Branch 2"_s);
        form.storeConfiguration(u"/tmp/new.ovpn"_s, true);
        QCOMPARE(store.ovpnStores.size(), 1);
        QCOMPARE(store.ovpnStores[0].path, u"/tmp/new.ovpn"_s);
        QCOMPARE(store.ovpnStores[0].profile[u"credential"_s].toObject()[u"item"_s].toString(), u"VPN Branch 2"_s);
        QVERIFY(!form.storeButton()->isEnabled());
        QVERIFY(form.configurationText().startsWith(u"Storing it in the item"_s));
        // and not twice at once
        form.storeConfiguration(u"/tmp/new.ovpn"_s, true);
        QCOMPARE(store.ovpnStores.size(), 1);
        emit store.ovpnStored(store.ovpnStores[0].token, QJsonObject{{u"ok"_s, false}, {u"error"_s, u"op: denied"_s}});
        QCOMPARE(form.configurationText(), u"Not stored: op: denied"_s);
        QVERIFY(form.storeButton()->isEnabled());
        form.storeConfiguration(u"/tmp/new.ovpn"_s, true);
        emit store.ovpnStored(store.ovpnStores[1].token,
                              QJsonObject{{u"ok"_s, true}, {u"name"_s, u"new.ovpn"_s}, {u"size"_s, 2048}});
        QCOMPARE(form.configurationText(),
                 u"In the item: new.ovpn (2 KB) The file it came from is not read any more: it can be deleted."_s);
        QCOMPARE(form.storeButton()->text(), u"Replace…"_s);
        showStoreButton(&form);
        shot(&form, u"form-ovpn-stored"_s);

        // without the item's name there is nowhere to store it
        form.field(u"item"_s)->setText({});
        form.storeConfiguration(u"/tmp/new.ovpn"_s, true);
        QCOMPARE(form.configurationText(), u"The vault's and the item's names are needed first."_s);
        QCOMPARE(store.ovpnStores.size(), 2);
    }

    void profileFormReadsTheItem()
    {
        // its plurals
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        const auto plain = qScopeGuard([] { Translations::uninstall(); });
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        ProfileForm form(&store);
        form.resize(720, 680);
        form.setData(store.data);
        form.show();
        ProfileForm *editor = &form;
        QVERIFY(editor->showProfile(u"acme"_s));
        QVERIFY(editor->mark(u"host"_s).isEmpty());
        editor->checkButton()->click();
        QCOMPARE(store.checks.size(), 1);
        QVERIFY(!editor->checkButton()->isEnabled());
        QCOMPARE(store.checks[0].second[u"credential"_s].toObject()[u"item"_s].toString(), u"VPN Acme"_s);
        QJsonObject result = FakeStore::fixture(u"check"_s);
        emit store.checked(store.checks[0].first, result);
        QVERIFY(editor->checkButton()->isEnabled());
        QCOMPARE(editor->mark(u"host"_s), u"found"_s);
        QCOMPARE(editor->mark(u"port"_s), u"found"_s);
        QCOMPARE(editor->mark(u"password"_s), u"missing"_s);
        QCOMPARE(editor->mark(u"realm"_s), u"optional"_s);
        QCOMPARE(editor->checkText(), u"VPN Acme was read, but it would not connect: the item has no \"password\" field"_s);

        // an answer that comes late, for another look, is not shown
        result[u"problem"_s] = QJsonValue::Null;
        editor->check();
        editor->check();
        emit store.checked(store.checks[1].first, result);
        QVERIFY(editor->checkText().startsWith(u"Reading the item"_s));
        emit store.checked(store.checks[2].first, result);
        QCOMPARE(editor->checkText(), u"VPN Acme was read: 2 networks and 1 domain."_s);
        shot(&form, u"form-checked"_s);
        if (auto *scroll = editor->findChild<QScrollArea *>()) {
            scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->maximum());
            shot(&form, u"form-fields"_s);
            scroll->verticalScrollBar()->setValue(0);
        }

        // nor one for a profile no longer shown
        editor->check();
        QVERIFY(editor->showProfile(u"lab"_s));
        emit store.checked(store.checks.last().first, result);
        QVERIFY(editor->mark(u"host"_s).isEmpty());
    }

    void profileFormKeepsCredentialsHere()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        ProfileForm form(&store);
        form.resize(720, 900);
        form.setData(store.data);
        form.show();
        QVERIFY(form.showProfile(u"depot"_s));
        QCOMPARE(form.source(), u"local"_s);
        QVERIFY(form.sourceChoice());
        QCOMPARE(form.sourceChoice()->current(), 1);
        QCOMPARE(form.field(u"local:host"_s)->text(), u"vpn.depot.example"_s);
        QCOMPARE(form.field(u"local:username"_s)->text(), u"bob"_s);
        QCOMPARE(form.field(u"local:routes"_s)->text(), u"10.30.0.0/16"_s);
        // no item, no look at it, no names for its fields; FortiGate has no psk
        QVERIFY(!form.field(u"vault"_s) && !form.checkButton() && !form.field(u"alias:host"_s));
        QVERIFY(!form.field(u"local:psk"_s));
        // the password kept is never shown, only said to be there
        QLineEdit *password = form.field(u"local:password"_s)->edit();
        QVERIFY(password->text().isEmpty());
        QCOMPARE(password->echoMode(), QLineEdit::Password);
        QCOMPARE(password->placeholderText(), u"Saved: type to replace it"_s);
        QVERIFY(form.forgetButton(u"password"_s));
        QVERIFY(!form.isDirty());
        shot(&form, u"form-local"_s);

        // a new password: the profile is the same, only the keychain hears of it
        QTest::keyClicks(password, u"s3cret"_s);
        QVERIFY(form.isDirty());
        QCOMPARE(form.pendingSecrets(), (QJsonObject{{u"password"_s, u"s3cret"_s}}));
        QVERIFY(!form.draft()[u"credential"_s].toObject()[u"fields"_s].toObject().contains(u"password"_s));
        QVERIFY(!form.save());
        QVERIFY(store.puts.isEmpty());
        QCOMPARE(store.secretPuts.size(), 1);
        QCOMPARE(store.secretPuts[0].id, u"depot"_s);
        QCOMPARE(store.secretPuts[0].secrets, (QJsonObject{{u"password"_s, u"s3cret"_s}}));
        QCOMPARE(form.status(), u"Saving the password…"_s);
        QVERIFY(!form.saveButton()->isEnabled());
        QSignalSpy saved(&form, &ProfileForm::saved);
        emit store.secretsSaved(store.secretPuts[0].token, {{u"ok"_s, true}});
        QCOMPARE(saved.size(), 1);
        QCOMPARE(form.status(), u"Saved."_s);
        QVERIFY(!form.isDirty());
        QVERIFY(form.field(u"local:password"_s)->text().isEmpty());

        // forgotten on Save
        form.forgetButton(u"password"_s)->click();
        QCOMPARE(form.pendingSecrets(), (QJsonObject{{u"password"_s, QJsonValue::Null}}));
        QVERIFY(!form.save());
        QVERIFY(store.secretPuts.last().secrets[u"password"_s].isNull());

        // the passwords file is locked: its master password, then again
        bool asked = false;
        answerVault(&store, u"correct horse"_s, &asked);
        emit store.secretsSaved(store.secretPuts.last().token,
                                {{u"ok"_s, false},
                                 {u"vault"_s, u"locked"_s},
                                 {u"error"_s, u"the passwords file is locked: its master password is needed"_s}});
        QVERIFY(asked);
        QCOMPARE(store.vaultCalls.size(), 1);
        QCOMPARE(store.vaultCalls[0].action, SettingsStore::VaultAction::Unlock);
        QCOMPARE(store.vaultCalls[0].password, u"correct horse"_s);
        QCOMPARE(store.secretPuts.size(), 3);
        QVERIFY(store.secretPuts.last().secrets[u"password"_s].isNull());
        // the keychain says no
        emit store.secretsSaved(store.secretPuts.last().token,
                                {{u"ok"_s, false}, {u"error"_s, u"User canceled the operation."_s}});
        QCOMPARE(form.status(), u"The password was not saved: User canceled the operation."_s);
        QVERIFY(form.saveButton()->isEnabled());

        // what the library refuses is said under its field
        QVERIFY(form.showProfile(u"depot"_s));
        QTest::keyClicks(form.field(u"local:port"_s)->edit(), u"x"_s);
        store.refusal = {{u"ok"_s, false}, {u"field"_s, u"port"_s}, {u"error"_s, u"invalid port: \"x\""_s}};
        QVERIFY(!form.save());
        QVERIFY(form.field(u"local:port"_s)->hasProblem());
        QCOMPARE(form.status(), u"Not saved: see the field in red."_s);
        store.refusal = {{u"ok"_s, false}, {u"field"_s, u"host"_s}, {u"error"_s, u"invalid host: empty"_s}};
        QVERIFY(!form.save());
        QVERIFY(form.field(u"local:host"_s)->hasProblem());

        // removing it says where its passwords go
        QVERIFY(form.showProfile(u"depot"_s));
        answer(QMessageBox::Cancel);
        form.removeCurrent();
        QVERIFY(store.removed.isEmpty());
    }

    void profileFormSwitchesSource()
    {
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        ProfileForm form(&store);
        form.resize(720, 900);
        form.setData(store.data);
        form.show();
        QVERIFY(form.showProfile(u"acme"_s));
        QCOMPARE(form.source(), u"1password"_s);
        form.sourceChoice()->setCurrent(1);
        QTRY_COMPARE(form.source(), u"local"_s);
        QVERIFY(form.field(u"local:host"_s));
        QVERIFY(form.field(u"local:host"_s)->text().isEmpty());
        QVERIFY(form.isDirty());
        QCOMPARE(form.draft()[u"credential"_s].toObject(), (QJsonObject{{u"source"_s, u"local"_s}}));
        QTest::keyClicks(form.field(u"local:host"_s)->edit(), u"vpn.example.com"_s);
        // and back: the item is still there, as it was saved
        form.sourceChoice()->setCurrent(0);
        QTRY_COMPARE(form.source(), u"1password"_s);
        QCOMPARE(form.field(u"item"_s)->text(), u"VPN Acme"_s);
        QVERIFY(!form.isDirty());
        form.sourceChoice()->setCurrent(1);
        QTRY_VERIFY(form.field(u"local:host"_s));
        QCOMPARE(form.field(u"local:host"_s)->text(), u"vpn.example.com"_s);

        // with 1Password off, a new one is kept here, with nothing to choose
        store.data[u"onepassword_on"_s] = false;
        form.setData(store.data);
        form.startNew(u"forti"_s);
        QCOMPARE(form.source(), u"local"_s);
        QVERIFY(!form.sourceChoice());
        QTest::keyClicks(form.field(u"name"_s)->edit(), u"New Depot"_s);
        QTest::keyClicks(form.field(u"local:host"_s)->edit(), u"vpn.example.com"_s);
        QTest::keyClicks(form.field(u"local:username"_s)->edit(), u"bob"_s);
        QTest::keyClicks(form.field(u"local:password"_s)->edit(), u"s3cret"_s);
        QSignalSpy saved(&form, &ProfileForm::saved);
        QVERIFY(!form.save());
        const QJsonObject cred = store.puts.last().first[u"credential"_s].toObject();
        QCOMPARE(cred, (QJsonObject{{u"source"_s, u"local"_s},
                                    {u"fields"_s, QJsonObject{{u"host"_s, u"vpn.example.com"_s}, {u"username"_s, u"bob"_s}}}}));
        QCOMPARE(store.secretPuts.last().id, u"new-depot"_s);
        // said added once its password is kept
        QVERIFY(saved.isEmpty());
        QVERIFY(!form.isDrafting());
        emit store.secretsSaved(store.secretPuts.last().token,
                                {{u"ok"_s, false}, {u"error"_s, u"User canceled the operation."_s}});
        QCOMPARE(form.status(), u"New Depot was added, but not its password: User canceled the operation."_s);
        QVERIFY(form.save() == false);
        emit store.secretsSaved(store.secretPuts.last().token, {{u"ok"_s, true}});
        QCOMPARE(saved.size(), 1);
        QCOMPARE(saved[0][0].toString(), u"new-depot"_s);

        // a profile on 1Password while it is off says so
        QVERIFY(form.showProfile(u"acme"_s));
        QVERIFY(form.sourceChoice());
        const auto warned = [&form] {
            for (const Ui::Text *t : form.findChildren<Ui::Text *>()) {
                if (t->isVisibleTo(&form) && t->text().startsWith(u"1Password is turned off"_s))
                    return true;
            }
            return false;
        };
        // shown as the form is laid out
        QTRY_VERIFY(warned());
    }

    void settingsPageKeepsSecrets()
    {
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        const auto plain = qScopeGuard([] { Translations::uninstall(); });
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        SettingsPage window(&store);
        window.resize(720, 1200);
        window.setData(store.data);
        window.show();
        QVERIFY(window.onePasswordSwitch()->isChecked());
        QVERIFY(window.onePasswordDetails()->isVisibleTo(&window));
        QVERIFY(window.onePasswordWarning().isEmpty());
        QVERIFY(window.secretsText().contains(u"macOS keychain"_s));
        QVERIFY(window.secretsText().contains(u"1 password kept."_s));
        QVERIFY(!window.secretsChoice()->isVisibleTo(&window));
        shot(&window, u"settings-secrets"_s);

        // off: the connections on 1Password say so
        window.onePasswordSwitch()->click();
        QCOMPARE(store.settings.last()[u"onepassword"_s], QJsonValue(false));
        QVERIFY(!window.onePasswordDetails()->isVisibleTo(&window));
        QCOMPARE(window.onePasswordWarning(),
                 u"4 connections read their credentials from 1Password, and do not connect while this is off."_s);
        window.onePasswordSwitch()->click();
        QCOMPARE(store.settings.last()[u"onepassword"_s], QJsonValue(true));
        QVERIFY(window.onePasswordWarning().isEmpty());

        // on Linux, with the passwords file
        const auto shown = [&window](const QString &text) {
            for (Ui::Button *b : window.findChildren<Ui::Button *>()) {
                if (b->text() == text && b->isVisibleTo(&window))
                    return b;
            }
            return static_cast<Ui::Button *>(nullptr);
        };
        QJsonObject data = store.data;
        data[u"secrets"_s] = QJsonObject{{u"kind"_s, u"file"_s}, {u"file"_s, u"locked"_s}, {u"stored"_s, QJsonObject{}}};
        window.setData(data);
        QVERIFY(window.secretsChoice()->isVisibleTo(&window));
        QCOMPARE(window.secretsChoice()->current(), 1);
        QVERIFY(window.secretsText().contains(u"Locked"_s));
        QVERIFY(shown(u"Unlock…"_s) && !shown(u"Create…"_s) && !shown(u"Lock"_s));
        shot(&window, u"settings-secrets-file"_s);
        bool asked = false;
        answerVault(&store, u"correct horse"_s, &asked);
        shown(u"Unlock…"_s)->click();
        QVERIFY(asked);
        QCOMPARE(store.vaultCalls.last().action, SettingsStore::VaultAction::Unlock);
        data[u"secrets"_s] = QJsonObject{{u"kind"_s, u"file"_s}, {u"file"_s, u"open"_s}, {u"stored"_s, QJsonObject{}}};
        window.setData(data);
        QVERIFY(shown(u"Lock"_s) && shown(u"Change Master Password…"_s));
        shown(u"Lock"_s)->click();
        QCOMPARE(store.vaultCalls.last().action, SettingsStore::VaultAction::Lock);
        data[u"secrets"_s] = QJsonObject{{u"kind"_s, u"file"_s}, {u"file"_s, u"missing"_s}, {u"stored"_s, QJsonObject{}}};
        window.setData(data);
        QVERIFY(shown(u"Create…"_s));
        // the keyring: nothing to open here
        window.secretsChoice()->setCurrent(0);
        QVERIFY(!store.settings.last().contains(u"secrets"_s));
        window.secretsChoice()->setCurrent(1);
        QCOMPARE(store.settings.last()[u"secrets"_s].toString(), u"file"_s);
    }

    void masterPassword()
    {
        FakeStore store;
        QWidget parent;
        parent.show();
        // made: twice the same, long enough
        VaultPrompt make(&store, VaultPrompt::Mode::Create, &parent);
        make.show();
        QTest::keyClicks(make.passwordField()->edit(), u"short"_s);
        QTest::keyClicks(make.againField()->edit(), u"short"_s);
        make.goButton()->click();
        QCOMPARE(make.problem(), u"At least 8 character(s)."_s);
        QVERIFY(store.vaultCalls.isEmpty());
        make.passwordField()->edit()->setText(u"correct horse"_s);
        make.againField()->edit()->setText(u"correct house"_s);
        make.goButton()->click();
        QCOMPARE(make.problem(), u"The two are not the same."_s);
        make.againField()->edit()->setText(u"correct horse"_s);
        make.goButton()->click();
        QCOMPARE(store.vaultCalls.size(), 1);
        QCOMPARE(store.vaultCalls[0].action, SettingsStore::VaultAction::Create);
        QVERIFY(!make.goButton()->isEnabled());
        shot(&make, u"vault-create"_s);
        emit store.vaultDone(store.vaultCalls[0].token, {{u"ok"_s, true}});
        QCOMPARE(make.result(), int(QDialog::Accepted));

        // opened: a wrong one is said, and tried again
        VaultPrompt open(&store, VaultPrompt::Mode::Unlock, &parent);
        open.show();
        QVERIFY(!open.againField());
        QTest::keyClicks(open.passwordField()->edit(), u"wrong horse"_s);
        open.goButton()->click();
        emit store.vaultDone(store.vaultCalls.last().token,
                             {{u"ok"_s, false}, {u"error"_s, u"the master password is not the right one"_s}});
        QCOMPARE(open.problem(), u"That is not the master password."_s);
        QVERIFY(open.passwordField()->hasProblem());
        QVERIFY(open.isVisible());
        // an answer for another sheet is not this one's
        emit store.vaultDone(store.vaultCalls[0].token, {{u"ok"_s, true}});
        QVERIFY(open.isVisible());

        // a connection that finds the file locked asks, then connects
        QCOMPARE(ServiceText::vault(u"the passwords file is locked: its master password is needed"_s),
                 ServiceText::Vault::Locked);
        QCOMPARE(ServiceText::vault(u"there is no passwords file yet: choose its master password first"_s),
                 ServiceText::Vault::Missing);
        QCOMPARE(ServiceText::vault(u"the server refused the username or password"_s), ServiceText::Vault::Fine);
        MainWindow window(&store);
        window.resize(1000, 700);
        window.setState(m_state);
        window.show();
        QSignalSpy connecting(&window, &MainWindow::connectRequested);
        bool asked = false;
        answerVault(&store, u"correct horse"_s, &asked);
        window.unlockToConnect(u"depot"_s, false);
        QVERIFY(asked);
        QCOMPARE(connecting.size(), 1);
        QCOMPARE(connecting[0][0].toString(), u"depot"_s);
    }

    void settingsPage()
    {
        QStandardPaths::setTestModeEnabled(true);
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        SettingsPage window(&store);
        window.resize(720, 900);
        window.setData(store.data);
        window.show();
        QCOMPARE(window.hosts(), QStringList{u"192.0.2.53"_s});
        QTest::keyClicks(window.hostField()->edit(), u"192.0.2.300"_s);
        window.addHostButton()->click();
        QVERIFY(window.hostField()->hasProblem());
        QVERIFY(store.settings.isEmpty());
        window.hostField()->edit()->clear();
        QTest::keyClicks(window.hostField()->edit(), u"198.51.100.7"_s);
        QTest::keyClick(window.hostField()->edit(), Qt::Key_Return);
        QCOMPARE(store.settings.size(), 1);
        QCOMPARE(window.hosts(), (QStringList{u"192.0.2.53"_s, u"198.51.100.7"_s}));
        QVERIFY(window.hostField()->text().isEmpty());

        Ui::IconButton *drop = nullptr;
        for (Ui::IconButton *b : window.findChildren<Ui::IconButton *>()) {
            if (b->accessibleName() == u"Remove 192.0.2.53")
                drop = b;
        }
        QVERIFY(drop);
        drop->click();
        QTRY_COMPARE(store.settings.size(), 2);
        QCOMPARE(window.hosts(), QStringList{u"198.51.100.7"_s});
        // the rest of the settings goes along untouched
        QCOMPARE(store.settings.last()[u"always_local_hosts"_s].toArray().size(), 1);

        QCOMPARE(window.opText(), u"Found at /opt/homebrew/bin/op."_s);
        QTest::keyClicks(window.opField()->edit(), u"op"_s);
        store.refusal = {{u"ok"_s, false}, {u"field"_s, u"op_path"_s}, {u"error"_s, u"invalid op_path: not an absolute path"_s}};
        QTest::keyClick(window.opField()->edit(), Qt::Key_Return);
        QVERIFY(window.opField()->hasProblem());
        window.opField()->edit()->clear();
        QTest::keyClicks(window.opField()->edit(), u"/bin/sh"_s);
        QTest::keyClick(window.opField()->edit(), Qt::Key_Return);
        QCOMPARE(store.settings.last()[u"op_path"_s].toString(), u"/bin/sh"_s);
        QCOMPARE(window.opText(), u"Using /bin/sh."_s);
        window.opField()->edit()->clear();
        QTest::keyClick(window.opField()->edit(), Qt::Key_Return);
        QVERIFY(!store.settings.last().contains(u"op_path"_s));

        const QString file = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + u"/preferences.ini"_s;
        QFile::remove(file);
        window.setData(store.data);
        QVERIFY(window.notifySwitch(1)->isChecked());
        window.notifySwitch(1)->click();
        QVERIFY(!Preferences::notifies(Notice::Kind::Trouble));
        QVERIFY(Preferences::notifies(Notice::Kind::Input));
        shot(&window, u"settings-general"_s);
        window.notifySwitch(1)->click();
        QVERIFY(Preferences::notifies(Notice::Kind::Trouble));
    }

    void darkLooks()
    {
        // what the eye checks: TD_SHOTS
        const QPalette light = QApplication::palette();
        const auto restore = qScopeGuard([&light] { QApplication::setPalette(light); });
        QApplication::setPalette(darkPalette(light));

        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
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
        window.setState(state);
        QCOMPARE(window.page()->row().id, u"yard"_s);
        shot(&window, u"dark-window-code"_s);

        window.showConnection(u"lab"_s, ConnectionPage::Configuration);
        shot(&window, u"dark-window-configuration"_s);
        window.showSettings();
        shot(&window, u"dark-window-settings"_s);
    }

    // The knob is drawn where the switch is: after a click, and after a click the outside then agrees with or
    // turns back (the login item, which macOS may refuse).
    void switchMovesWithClicks()
    {
        Ui::Switch on;
        on.show();
        QVERIFY(QTest::qWaitForWindowExposed(&on));
        const auto knobAt = [&on](bool right) {
            const QImage image = on.grab().toImage();
            const qreal dpr = image.devicePixelRatio();
            const QPoint center = right ? QPoint(25, 11) : QPoint(11, 11);
            return image.pixelColor(center * dpr) == Qt::white;
        };
        QVERIFY(knobAt(false));

        QTest::mouseClick(&on, Qt::LeftButton);
        QVERIFY(on.isChecked());
        QTRY_VERIFY(knobAt(true));

        // the outside agrees: it stays on
        on.setCheckedQuietly(true);
        QTest::qWait(250);
        QVERIFY(knobAt(true));

        // turned off, the outside turns it back on
        QTest::mouseClick(&on, Qt::LeftButton);
        QVERIFY(!on.isChecked());
        on.setCheckedQuietly(true);
        QTest::qWait(250);
        QVERIFY(knobAt(true));

        // read back from a slot of toggled, as the login item does
        bool agrees = true;
        connect(&on, &QAbstractButton::toggled, &on, [&on, &agrees](bool checked) {
            on.setCheckedQuietly(agrees ? checked : !checked);
        });
        QTest::mouseClick(&on, Qt::LeftButton);
        QVERIFY(!on.isChecked());
        QTRY_VERIFY(knobAt(false));
        agrees = false;
        QTest::mouseClick(&on, Qt::LeftButton);
        QVERIFY(!on.isChecked());
        QTest::qWait(250);
        QVERIFY(knobAt(false));
        agrees = true;
        QTest::mouseClick(&on, Qt::LeftButton);
        QVERIFY(on.isChecked());
        QTRY_VERIFY(knobAt(true));

        on.setChecked(false);
        QTRY_VERIFY(knobAt(false));
    }

    // The pictures in the README:TD_SHOTS=folder ctest -R tst_app, then readme-*.png from the folder to
    // docs/images. Also social-preview.png, for the repository's settings on GitHub.
    void readmeShots()
    {
        if (qEnvironmentVariable("TD_SHOTS").isEmpty())
            QSKIP("only with TD_SHOTS");
        QFile file(QStringLiteral(SHOWCASE));
        QVERIFY(file.open(QIODevice::ReadOnly));
        const QJsonObject showcase = fromNow(QJsonDocument::fromJson(file.readAll()).object()).toObject();
        const auto parse = [](const QJsonObject &o) {
            const auto state = AppState::fromJson(QJsonDocument(o).toJson());
            return state ? *state : AppState();
        };
        const AppState state = parse(showcase);
        QCOMPARE(state.profiles.size(), 6);
        // the same look whatever this Mac's appearance, accent color and language
        const QPalette system = QApplication::palette();
        const QLocale locale;
        QLocale::setDefault(QLocale(QLocale::English, QLocale::UnitedStates));
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        const auto restore = qScopeGuard([&system, &locale] {
            QApplication::setPalette(system);
            QLocale::setDefault(locale);
            Translations::uninstall();
        });
        const auto use = [](bool dark) {
            QPalette p = Theme::palette(dark);
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
            p.setColor(QPalette::Accent, p.color(QPalette::Highlight));
#endif
            QApplication::setPalette(p);
        };
        use(false);

        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.resize(1100, 640);
        window.setState(state);
        window.show();
        window.showConnection(u"head-office"_s);
        // twice the pixels, sharp on any screen, whatever this one is
        const auto sharp = [](QWidget *widget, const QRect &area) {
            for (int i = 0; i < 3; ++i) {
                QCoreApplication::sendPostedEvents();
                QCoreApplication::processEvents();
            }
            QImage image(area.size() * 2, QImage::Format_ARGB32_Premultiplied);
            image.setDevicePixelRatio(2);
            image.fill(Qt::transparent);
            widget->render(&image, QPoint(), QRegion(area));
            image.setDevicePixelRatio(1);
            return image;
        };
        // the menu bar is the system's on macOS, not part of the window
        bool dark = false;
        const auto framed = [&window, &sharp, &dark] {
            QMenuBar *bar = window.menuBar();
            const int top = bar->isNativeMenuBar() || !bar->isVisible() ? 0 : bar->height();
            return asWindow(sharp(&window, QRect(0, top, window.width(), window.height() - top)), dark);
        };
        // the gallery shows what is beside the list, larger
        const auto pane = [&sharp, &dark](MainWindow &w) {
            const QWidget *stack = w.page()->parentWidget();
            return asCard(sharp(&w, QRect(stack->mapTo(&w, QPoint()), stack->size())), dark);
        };
        const QImage main = framed();

        QuickPanel panel;
        panel.setState(state);
        panel.show();
        const QImage quick = sharp(&panel, panel.rect());

        // at the top: the window, and the quick panel over its corner, on the icon's colors
        {
            const int margin = 120;
            const QRect windowAt(margin, margin, main.width(), main.height());
            const QRect panelAt(windowAt.right() - 440, margin + 150, quick.width(), quick.height());
            const QRect canvas = (windowAt | panelAt).adjusted(-margin, -margin, margin, margin);
            QImage hero(canvas.size(), QImage::Format_ARGB32_Premultiplied);
            hero.fill(Qt::transparent);
            QPainter p(&hero);
            p.setRenderHint(QPainter::Antialiasing);
            QLinearGradient sky(0, 0, hero.width(), hero.height());
            sky.setColorAt(0, QColor(0x5aa9ff));
            sky.setColorAt(0.55, QColor(0x4a6bf2));
            sky.setColorAt(1, QColor(0x3b2fc4));
            p.setPen(Qt::NoPen);
            p.setBrush(sky);
            p.drawRoundedRect(hero.rect(), 48, 48);
            dropShadow(p, windowAt, 24, 48);
            p.drawImage(windowAt.topLeft(), main);
            dropShadow(p, panelAt, 24, 48);
            p.drawImage(panelAt.topLeft(), quick);
            p.end();
            shot(hero, u"readme-hero"_s);
        }

        // the gallery
        window.showConnection(u"depot"_s, ConnectionPage::Routes);
        shot(pane(window), u"readme-routes"_s);
        window.showAssistant();
        window.assistant()->setAnimated(false);
        shot(pane(window), u"readme-new"_s);
        window.assistant()->restart();
        window.showSettings();
        shot(pane(window), u"readme-settings"_s);
        {
            // the one that dropped, on its way back
            AppState kept = state;
            const qint64 now = QDateTime::currentSecsSinceEpoch();
            KeepUpInfo &keep = kept.profiles[4].keepUp;
            keep.has = true;
            keep.from = u"08:00"_s;
            keep.to = u"18:00"_s;
            keep.days = u"Mon, Tue, Wed, Thu, Fri"_s;
            keep.phase = KeepUpInfo::Phase::Waiting;
            keep.attempt = 1;
            keep.attempts = 3;
            keep.next = now + 45;
            keep.droppedAt = now - 70;
            keep.why = u"openvpn stopped"_s;
            window.setState(kept);
            window.showConnection(u"store"_s, ConnectionPage::Overview);
            QCOMPARE(window.page()->row().id, u"store"_s);
            shot(pane(window), u"readme-keep-up"_s);
            window.setState(state);
        }

        dark = true;
        use(true);
        window.showConnection(u"yard"_s);
        shot(pane(window), u"readme-code-dark"_s);
        {
            // in Portuguese: the service's words are translated as the state is read
            QVERIFY(Translations::install(QLocale(QLocale::Portuguese, QLocale::Brazil)));
            QLocale::setDefault(QLocale(QLocale::Portuguese, QLocale::Brazil));
            QJsonObject left = showcase;
            left[u"dirt"_s] = QJsonArray{QJsonObject{{u"text"_s, u"a resolver is bound to utun5, which is gone"_s},
                                                     {u"blocking"_s, false},
                                                     {u"remedy"_s, u"service"_s}}};
            FakeStore pt;
            pt.data = FakeStore::fixture(u"editable"_s);
            MainWindow other(&pt);
            other.resize(1100, 640);
            other.setState(parse(left));
            other.show();
            other.showHealth();
            emit pt.toolsRead(FakeStore::fixture(u"tools"_s));
            shot(pane(other), u"readme-diagnostics-pt-dark"_s);
            QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
            QLocale::setDefault(QLocale(QLocale::English, QLocale::UnitedStates));
        }
        dark = false;
        use(false);

        // a connection coming up in the quick panel, as an animated PNG
        {
            const qint64 now = QDateTime::currentSecsSinceEpoch();
            const auto with = [&showcase, &parse](const QJsonObject &lab) {
                QJsonArray profiles = showcase[u"profiles"_s].toArray();
                for (qsizetype i = 0; i < profiles.size(); ++i) {
                    QJsonObject o = profiles[i].toObject();
                    // nothing else asks for attention
                    if (o.value(u"id"_s).toString() == "yard"_L1) {
                        o[u"state"_s] = u"disconnected"_s;
                        o.remove(u"session"_s);
                    }
                    if (o.value(u"id"_s).toString() == "lab"_L1 && !lab.isEmpty()) {
                        o[u"state"_s] = u"managed"_s;
                        o[u"iface"_s] = lab[u"iface"_s];
                        o[u"session"_s] = lab;
                    }
                    profiles[i] = o;
                }
                QJsonObject s = showcase;
                s[u"profiles"_s] = profiles;
                return parse(s);
            };
            const QJsonObject connecting{{u"id"_s, u"lab"_s},         {u"name"_s, u"Lab"_s},
                                         {u"stack"_s, u"ipsec"_s},    {u"state"_s, u"connecting"_s},
                                         {u"step"_s, u"CONNECTING"_s}, {u"since"_s, now},
                                         {u"iface"_s, QJsonValue()},  {u"routes"_s, QJsonArray()}};
            const QJsonObject up{{u"id"_s, u"lab"_s},
                                 {u"name"_s, u"Lab"_s},
                                 {u"stack"_s, u"ipsec"_s},
                                 {u"state"_s, u"connected"_s},
                                 {u"since"_s, now - 20},
                                 {u"iface"_s, u"utun7"_s},
                                 {u"routes"_s, QJsonArray{u"10.80.0.0/16"_s, u"10.81.4.0/24"_s}},
                                 {u"dns_domains"_s, QJsonArray{u"lab.example"_s}}};
            const QList<std::pair<AppState, int>> steps{
                {with({}), 1600}, {with(connecting), 1800}, {with(up), 3200}};
            QuickPanel connect;
            connect.setState(steps[0].first);
            connect.show();
            connect.setFixedSize(connect.size());
            QList<std::pair<QImage, int>> frames;
            for (const auto &[at, ms] : steps) {
                connect.setState(at);
                frames.append({sharp(&connect, connect.rect()), ms});
            }
            QFile animation(QDir(qEnvironmentVariable("TD_SHOTS")).filePath(u"readme-connect.png"_s));
            QVERIFY(animation.open(QIODevice::WriteOnly));
            animation.write(animatedPng(frames));
        }

        // GitHub's social preview: 1280 × 640, uploaded by hand in the repository's settings
        {
            QImage card(1280, 640, QImage::Format_ARGB32_Premultiplied);
            QPainter p(&card);
            p.setRenderHints(QPainter::Antialiasing | QPainter::SmoothPixmapTransform | QPainter::TextAntialiasing);
            QLinearGradient sky(0, 0, card.width(), card.height());
            sky.setColorAt(0, QColor(0x5aa9ff));
            sky.setColorAt(0.55, QColor(0x4a6bf2));
            sky.setColorAt(1, QColor(0x3b2fc4));
            p.fillRect(card.rect(), sky);
            const QImage small = main.scaledToWidth(820, Qt::SmoothTransformation);
            const QRect windowAt(600, 110, small.width(), small.height());
            dropShadow(p, windowAt, 12, 28);
            p.drawImage(windowAt.topLeft(), small);
            QSvgRenderer(QStringLiteral(ICON)).render(&p, QRectF(64, 70, 120, 120));
            QFont font = QApplication::font();
            const auto text = [&p, &font](const QRect &at, int px, QFont::Weight weight, int alpha, const QString &s) {
                font.setPixelSize(px);
                font.setWeight(weight);
                p.setFont(font);
                p.setPen(QColor(255, 255, 255, alpha));
                p.drawText(at, Qt::AlignLeft | Qt::AlignTop | Qt::TextWordWrap, s);
            };
            text(QRect(72, 214, 520, 90), 72, QFont::Bold, 255, u"TunnelDeck"_s);
            text(QRect(72, 312, 500, 50), 34, QFont::DemiBold, 255, u"Your VPNs, side by side."_s);
            text(QRect(72, 372, 480, 140), 24, QFont::Normal, 225,
                 u"OpenVPN, FortiGate SSL VPN, IPsec, Cisco Secure Access and SonicWall SSL VPN, each with only "
                 "its own networks and domains."_s);
            text(QRect(72, 540, 480, 40), 22, QFont::DemiBold, 225, u"macOS  ·  Linux"_s);
            p.end();
            shot(card, u"social-preview"_s);
        }
    }

    void licenseCard()
    {
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        const auto plain = qScopeGuard([] { Translations::uninstall(); });
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        SettingsPage page(&store);
        page.resize(720, 1600);
        page.setData(store.data);
        page.show();
        // an older library says nothing of it
        QVERIFY(!page.licenseCard()->isVisibleTo(&page));

        page.setLicense(m_state.license);
        QVERIFY(page.licenseCard()->isVisibleTo(&page));
        QCOMPARE(page.licenseText(),
                 u"Licensed to Ana Example.\nAna Example (ana@example.com)\nNew versions are included until January "
                 "10, 2028; each one that comes out by then stays licensed for good."_s);
        QVERIFY(page.removeLicenseButton()->isVisibleTo(&page));
        shot(page.licenseCard(), u"settings-license"_s);

        // a key refused says why
        store.licenseAnswer = {{u"ok"_s, false}, {u"error"_s, u"the license is damaged"_s}};
        QTest::keyClicks(page.licenseField()->edit(), u"TD1-x"_s);
        page.addLicenseButton()->click();
        QCOMPARE(store.licensesGiven, QStringList{u"TD1-x"_s});
        QVERIFY(page.licenseField()->hasProblem());
        QCOMPARE(page.licenseRefusal(), u"The license was not added: the license is damaged"_s);
        shot(page.licenseCard(), u"settings-license-refused"_s);

        // one that checks out shows at once, and the state is read again
        QSignalSpy changed(&store, &SettingsStore::licenseChanged);
        const QJsonObject org{{u"kind"_s, u"organization"_s}, {u"id"_s, u"TD-2"_s},         {u"name"_s, u"IT"_s},
                              {u"email"_s, u"it@example.com"_s},  {u"org"_s, u"Example Ltd"_s}, {u"seats"_s, 40},
                              {u"updates_until"_s, u"2028-12-31"_s}, {u"covers"_s, true},     {u"system"_s, true}};
        store.licenseAnswer = {{u"ok"_s, true}, {u"state"_s, u"licensed"_s}, {u"license"_s, org},
                               {u"buy_url"_s, u"https://example.com/buy"_s}};
        page.licenseField()->setText(u"TD1-y"_s);
        page.addLicenseButton()->click();
        QCOMPARE(changed.count(), 1);
        QVERIFY(page.licenseField()->text().isEmpty());
        QVERIFY(page.licenseRefusal().isEmpty());
        QVERIFY(page.licenseText().startsWith(u"Licensed to Example Ltd.\nExample Ltd, 40 seats\n"_s));
        QVERIFY(page.licenseText().endsWith(u"Installed for everyone on this computer, by your organization."_s));
        // the organization's is theirs to remove
        QVERIFY(!page.removeLicenseButton()->isVisibleTo(&page));

        // removing this user's asks first
        page.setLicense(m_state.license);
        answer(QMessageBox::Cancel);
        page.removeLicenseButton()->click();
        QCOMPARE(store.licenseRemovals, 0);
        answerDestructive();
        page.removeLicenseButton()->click();
        QCOMPARE(store.licenseRemovals, 1);
        QCOMPARE(page.licenseText(), u"Evaluation: 59 days left, until February 7, 2027."_s);
        QVERIFY(!page.removeLicenseButton()->isVisibleTo(&page));

        // compiled without it: nothing to add
        LicenseInfo own;
        own.state = LicenseInfo::State::SelfBuilt;
        page.setLicense(own);
        QVERIFY(page.licenseText().startsWith(u"This copy was compiled with licensing turned off.\n"_s));
        QVERIFY(!page.licenseField()->isVisibleTo(&page));
        shot(page.licenseCard(), u"settings-license-own"_s);
    }

    void licenseBanner()
    {
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        const auto plain = qScopeGuard([] { Translations::uninstall(); });
        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.resize(1100, 720);
        window.setState(m_state);
        window.show();
        window.showConnection(u"depot"_s);
        QVERIFY(window.banner().isEmpty());

        // weeks left: nothing to say yet
        AppState state = m_state;
        state.license = {};
        state.license.state = LicenseInfo::State::Trial;
        state.license.until = QDate(2027, 2, 7);
        state.license.daysLeft = 30;
        window.setState(state);
        QVERIFY(window.banner().isEmpty());
        state.license.daysLeft = 5;
        window.setState(state);
        QCOMPARE(window.banner(), u"Evaluation: 5 days left, until February 7, 2027."_s);

        state.license.state = LicenseInfo::State::Required;
        window.setState(state);
        QVERIFY(window.banner().startsWith(u"The evaluation is over, so TunnelDeck no longer opens new "_s));
        shot(&window, u"window-license"_s);
        Ui::Button *go = nullptr;
        for (Ui::Button *b : window.findChildren<Ui::Button *>()) {
            if (b->text() == u"License…"_s && b->isVisibleTo(&window))
                go = b;
        }
        QVERIFY(go);
        go->click();
        QVERIFY(window.settings()->isVisibleTo(&window));
        QVERIFY(window.settings()->licenseText().startsWith(u"The evaluation is over"_s));
        // Settings says it itself
        QVERIFY(window.banner().isEmpty());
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
        QCOMPARE(ServiceText::translate(
                     u"Acme is connected over IPsec with the same user name and another password: one of the two at a time"_s),
                 u"Acme está conectada por IPsec com o mesmo usuário e outra senha: uma das duas por vez"_s);
        // the license, the months in the same language
        QCOMPARE(Describe::license(m_state.license), u"Licenciado para Ana Example."_s);
        LicenseInfo trial;
        trial.state = LicenseInfo::State::Trial;
        trial.until = QDate(2027, 2, 7);
        trial.daysLeft = 1;
        QCOMPARE(Describe::license(trial), u"Avaliação: falta 1 dia, até 7 de fevereiro de 2027."_s);
        QCOMPARE(ServiceText::translate(u"the 60-day evaluation of TunnelDeck is over: a license is needed to "
                                        "connect"_s),
                 u"a avaliação de 60 dias do TunnelDeck terminou: é preciso uma licença para conectar"_s);
        QCOMPARE(ServiceText::translate(u"the license's end of updates is not valid"_s),
                 u"a licença tem um campo inválido: fim das atualizações"_s);
        QCOMPARE(ServiceText::translate(u"openvpn stopped: openvpn was killed"_s), u"o openvpn parou: o openvpn foi encerrado à força"_s);
        QCOMPARE(ServiceText::translate(u"cannot start openvpn: No such file"_s), u"não foi possível iniciar o openvpn: No such file"_s);
        QCOMPARE(ServiceText::translate(u"10.99.1.0/24 already goes through Acme HQ (utun9), and stays there"_s),
                 u"10.99.1.0/24 já passa por Acme HQ (utun9) e continua lá"_s);
        QCOMPARE(ServiceText::translate(u"the server offered more than 256 networks: 3 were left out"_s),
                 u"o servidor ofereceu mais de 256 redes: 3 ficaram de fora"_s);
        QCOMPARE(QCoreApplication::translate("TrustPrompt", "Trust the server of %1?").arg(u"Depot"_s),
                 u"Confiar no servidor de Depot?"_s);
        QCOMPARE(QCoreApplication::translate("MainWindow", "Add your first VPN"), u"Adicione sua primeira VPN"_s);
        QCOMPARE(QCoreApplication::translate("Ui::Steps", "Step %1 of %2").arg(2).arg(3), u"Passo 2 de 3"_s);
        QCOMPARE(QCoreApplication::translate("SetupAssistant", "Add a VPN"), u"Adicionar uma VPN"_s);
        QCOMPARE(QCoreApplication::translate("SetupAssistant", "%1 was read, but it lacks: %2.")
                     .arg(u"VPN Acme"_s, u"username"_s),
                 u"VPN Acme foi lido, mas falta nele: username."_s);
        QCOMPARE(QCoreApplication::translate("SetupAssistant", "%n file(s) that came with it included", nullptr, 2),
                 u"2 arquivos que vieram com ela incluídos"_s);
        QCOMPARE(ServiceText::translate(u"asking GitHub for the latest version: timeout: global"_s),
                 u"ao perguntar ao GitHub pela versão mais recente: timeout: global"_s);
        QCOMPARE(QCoreApplication::translate("UpdateStrip", "TunnelDeck %1 is available.").arg(u"0.3.0"_s),
                 u"O TunnelDeck 0.3.0 está disponível."_s);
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

        FakeStore store;
        store.data = FakeStore::fixture(u"editable"_s);
        MainWindow window(&store);
        window.resize(1000, 700);
        window.setState(*state);
        window.show();
        window.showConnection(u"depot"_s);
        QCOMPARE(window.list()->item(0)->text(), u"Principal"_s);
        QStringList menus;
        for (QAction *a : window.menuBar()->actions())
            menus.append(a->text());
        QCOMPARE(menus, (QStringList{u"Arquivo"_s, u"Editar"_s, u"Conexão"_s, u"Conexões"_s, u"Visualizar"_s,
                                     u"Janela"_s, u"Ajuda"_s}));
        shot(&window, u"pt-window-depot"_s);
        window.showConnection(u"store"_s);
        shot(&window, u"pt-window-store"_s);
        // kept up in its hours, on its way back
        {
            AppState kept = *state;
            KeepUpInfo &k = kept.profiles[4].keepUp;
            k.has = true;
            k.from = u"08:00"_s;
            k.to = u"18:00"_s;
            k.phase = KeepUpInfo::Phase::Waiting;
            k.attempt = 1;
            k.attempts = 3;
            k.next = QDateTime::currentSecsSinceEpoch() + 45;
            k.droppedAt = QDateTime::currentSecsSinceEpoch() - 70;
            k.why = ServiceText::translate(u"the login reached the gateway's time limit: sign in again"_s);
            window.setState(kept);
            QCOMPARE(window.page()->keepUpChip()->text(), u"08:00 às 18:00"_s);
            QVERIFY(window.page()->noteTitle().startsWith(u"Caiu às "_s));
            QVERIFY(window.page()->noteText().contains(
                u"A última tentativa falhou: o login chegou ao limite de tempo do gateway: entre de novo"_s));
            QCOMPARE(Describe::brief(kept.profiles[4], 0), u"Reconectando…"_s);
            shot(&window, u"pt-window-keep-up"_s);
            window.setState(*state);
        }
        QuickPanel panel;
        panel.setState(*state);
        panel.show();
        shot(&panel, u"pt-quick-panel"_s);

        window.showConnection(u"lab"_s, ConnectionPage::Configuration);
        ProfileForm *form = window.configuration();
        QCOMPARE(form->saveButton()->text(), u"Salvar"_s);
        form->keepUpEditor()->onSwitch()->click();
        form->check();
        QJsonObject read = FakeStore::fixture(u"check"_s);
        emit store.checked(store.checks.last().first, read);
        QCOMPARE(form->checkText(), u"VPN Acme foi lido, mas não conectaria: o item não tem o campo \"password\""_s);
        read[u"problem"_s] = QJsonValue::Null;
        form->check();
        emit store.checked(store.checks.last().first, read);
        QCOMPARE(form->checkText(), u"VPN Acme foi lido: 2 redes e 1 domínio."_s);
        shot(&window, u"pt-window-configuration"_s);
        // as it was: no question about changes left unsaved
        form->keepUpEditor()->onSwitch()->click();
        QVERIFY(!form->isDirty());
        // an OpenVPN connection: the configuration its item holds, and one put there
        window.showConnection(u"branch"_s, ConnectionPage::Configuration);
        form = window.configuration();
        QCOMPARE(form->storeButton()->text(), u"Guardar no 1Password…"_s);
        form->check();
        emit store.checked(
            store.checks.last().first,
            QJsonObject{{u"ok"_s, true}, {u"title"_s, u"VPN Branch"_s}, {u"fields"_s, QJsonArray{}},
                        {u"configuration_problem"_s,
                         u"the item has more than one OpenVPN configuration attached (a.ovpn, b.ovpn): "
                         "leave only one"_s},
                        {u"configurations"_s, QJsonArray{QJsonObject{{u"name"_s, u"a.ovpn"_s}, {u"size"_s, 10}},
                                                         QJsonObject{{u"name"_s, u"b.ovpn"_s}, {u"size"_s, 10}}}}});
        QCOMPARE(form->configurationText(),
                 u"o item tem mais de uma configuração do OpenVPN anexada (a.ovpn, b.ovpn): deixe só uma"_s);
        store.inspection = {{u"ok"_s, true}, {u"missing"_s, QJsonArray{}}};
        form->storeConfiguration(u"/tmp/filial.ovpn"_s, true);
        emit store.ovpnStored(store.ovpnStores.last().token,
                              QJsonObject{{u"ok"_s, true}, {u"name"_s, u"filial.ovpn"_s}, {u"size"_s, 9216}});
        QCOMPARE(form->configurationText(),
                 u"No item: filial.ovpn (9 KB) O arquivo de onde ela veio não é mais lido: pode ser apagado."_s);
        QCOMPARE(form->storeButton()->text(), u"Trocar…"_s);
        showStoreButton(form);
        shot(&window, u"pt-window-ovpn-item"_s);
        window.showSettings();
        shot(&window, u"pt-window-settings"_s);
        window.showHealth();
        emit store.toolsRead(FakeStore::fixture(u"tools"_s));
        shot(&window, u"pt-window-diagnostics"_s);

        // English has its plurals
        QVERIFY(Translations::install(QLocale(QLocale::English, QLocale::UnitedStates)));
        QCOMPARE(Describe::status(m_state.profiles[2]), u"Connected on utun9 with 2 routes"_s);
        QCOMPARE(QCoreApplication::translate(
                     "ConnectionPage",
                     "Type the code sent to you, or shown by your authenticator app: %n second(s) left.", nullptr, 1),
                 u"Type the code sent to you, or shown by your authenticator app: 1 second left."_s);
    }

    // tunneldeckctl asks the app to connect a profile and hears how its
    // sign-in goes, line by line, until done
    void appLinkTalksToTunneldeckctl()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString path = dir.filePath(u"app.sock"_s);
        const QByteArray name = QFile::encodeName(path);
        // one left by an app that stopped
        QVERIFY(bindAt(name) >= 0);
        AppLink link;
        QVERIFY(link.listen(path));
        struct stat info{};
        QCOMPARE(::lstat(name.constData(), &info), 0);
        QCOMPARE(info.st_mode & 0777, mode_t(0600));
        QSignalSpy asked(&link, &AppLink::connectRequested);

        const int ctl = connectTo(name);
        QVERIFY(ctl >= 0);
        const QByteArray request = R"({"request":"connect","profile":"acme"})" "\n";
        QCOMPARE(::write(ctl, request.constData(), size_t(request.size())), ssize_t(request.size()));
        QTRY_COMPARE(asked.count(), 1);
        QCOMPARE(asked[0][0].toString(), u"acme"_s);
        link.stage(u"other"_s, u"not this one"_s, {}, false);
        link.stage(u"acme"_s, u"Approve the sign-in on your phone: 72"_s, u"72"_s, false);
        link.finished(u"other"_s, u"nor this"_s);
        link.finished(u"acme"_s, {});
        const QList<QByteArray> lines = readAll(ctl).split('\n');
        ::close(ctl);
        QCOMPARE(lines.size(), 3);
        const QJsonObject stage = QJsonDocument::fromJson(lines[0]).object();
        QCOMPARE(stage[u"event"_s].toString(), u"stage"_s);
        QCOMPARE(stage[u"number"_s].toString(), u"72"_s);
        QCOMPARE(stage[u"needs_user"_s].toBool(true), false);
        const QJsonObject done = QJsonDocument::fromJson(lines[1]).object();
        QCOMPARE(done[u"event"_s].toString(), u"done"_s);
        QCOMPARE(done[u"error"_s].toString(u"-"_s), QString());
        QVERIFY(lines[2].isEmpty());

        // what is not a request is answered and let go
        const int stranger = connectTo(name);
        QVERIFY(stranger >= 0);
        const QByteArray junk = "GET / HTTP/1.1\n";
        QCOMPARE(::write(stranger, junk.constData(), size_t(junk.size())), ssize_t(junk.size()));
        QVERIFY(readAll(stranger).contains(R"("event":"done")"));
        ::close(stranger);
        QCOMPARE(asked.count(), 1);
    }

    void appLinkLeavesOtherFilesAlone()
    {
        QTemporaryDir dir;
        const QString path = dir.filePath(u"app.sock"_s);
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.close();
        AppLink link;
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"something else is at"_s));
        QVERIFY(!link.listen(path));
        QVERIFY(QFileInfo(path).isFile());
    }

private:
    static int bindAt(const QByteArray &name)
    {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, name.constData(), size_t(name.size()));
        const int bound = ::bind(fd, reinterpret_cast<const sockaddr *>(&address), sizeof address);
        ::close(fd);
        return bound;
    }

    static int connectTo(const QByteArray &name)
    {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, name.constData(), size_t(name.size()));
        if (::connect(fd, reinterpret_cast<const sockaddr *>(&address), sizeof address) != 0) {
            ::close(fd);
            return -1;
        }
        return fd;
    }

    // until the app closes it, letting the app's loop run meanwhile
    static QByteArray readAll(int fd)
    {
        ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
        QByteArray out;
        QDeadlineTimer deadline(5000);
        while (!deadline.hasExpired()) {
            char buffer[512];
            const ssize_t n = ::read(fd, buffer, sizeof buffer);
            if (n == 0)
                break;
            if (n > 0)
                out.append(buffer, n);
            else
                QTest::qWait(20);
        }
        return out;
    }
};

QTEST_MAIN(TestApp)
#include "tst_app.moc"
