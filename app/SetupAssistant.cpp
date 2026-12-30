#include "SetupAssistant.h"

#include "Platform.h"
#include "ServiceText.h"
#include "SettingsStore.h"
#include "VaultPrompt.h"
#include "ui/Widgets.h"

#include <QAction>
#include <QDir>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFile>
#include <QFileDialog>
#include <QGraphicsOpacityEffect>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMimeData>
#include <QPainter>
#include <QProcess>
#include <QPropertyAnimation>
#include <QRegularExpression>
#include <QScrollArea>
#include <QStandardPaths>
#include <QUrl>
#include <QVBoxLayout>

#include <array>

using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

// how wide the questions are, however wide the window
constexpr int Column = 560;

// a configuration, by its name: what else it is the library says
bool looksLikeConfiguration(const QString &path)
{
    return path.endsWith(u".ovpn", Qt::CaseInsensitive) || path.endsWith(u".conf", Qt::CaseInsensitive);
}

// What a kind of VPN looks like wherever the assistant shows it.
struct Look
{
    Icons::Name icon;
    QColor from;
    QColor to;
    QString name;
};

Look look(const QString &kind)
{
    if (kind == u"openvpn")
        return {Icons::Name::Document, QColor(0xff9f0a), QColor(0xff6b3d), u"OpenVPN"_s};
    if (kind == u"forti")
        return {Icons::Name::Shield, QColor(0xff5e57), QColor(0xff2d55), u"FortiGate SSL"_s};
    if (kind == u"cisco")
        return {Icons::Name::Globe, QColor(0x32ade6), QColor(0x0a84ff), u"Cisco Secure Access"_s};
    if (kind == u"ipsec")
        return {Icons::Name::Key, QColor(0xaf52de), QColor(0x5856d6), u"IPsec"_s};
    if (kind == u"sonicwall")
        return {Icons::Name::Server, QColor(0x34c759), QColor(0x00a37a), u"SonicWall SSL VPN"_s};
    return {Icons::Name::Plus, QColor(0x0a84ff), QColor(0x5856d6), {}};
}

// the id the settings will give a name, near enough for its colors
QString slug(const QString &name)
{
    QString out;
    const QString plain = name.toLower().normalized(QString::NormalizationForm_KD);
    for (const QChar c : plain) {
        if (c.isLetterOrNumber() && c.unicode() < 128)
            out += c;
        else if (!c.isMark() && !out.isEmpty() && !out.endsWith(u'-'))
            out += u'-';
    }
    while (out.endsWith(u'-'))
        out.chop(1);
    return out;
}

// A hairline across.
class Rule : public QWidget
{
public:
    Rule() { setFixedHeight(1); }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter(this).fillRect(rect(), Theme::surfaces(Theme::isDark(this)).line);
    }
};

// Where a configuration is dropped: pressed, it asks for the file instead.
class DropZone : public QAbstractButton
{
public:
    DropZone(const QString &title, const QString &text, Ui::Button *choose)
    {
        setCursor(Qt::PointingHandCursor);
        setFocusPolicy(Qt::NoFocus);
        setAccessibleName(title);
        const Look file = look(u"openvpn"_s);
        auto *badge = new Ui::Badge(Icons::Name::Download, file.from, file.to, 40);
        auto *name = new Ui::Text(title, 1.08, QFont::DemiBold);
        name->setAlignment(Qt::AlignCenter);
        auto *words = new Ui::Text(text, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
        words->setAlignment(Qt::AlignCenter);
        words->setWordWrap(true);
        for (QWidget *w : {static_cast<QWidget *>(badge), static_cast<QWidget *>(name), static_cast<QWidget *>(words)})
            w->setAttribute(Qt::WA_TransparentForMouseEvents);
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(20, 18, 20, 16);
        layout->setSpacing(4);
        layout->addWidget(badge, 0, Qt::AlignHCenter);
        layout->addSpacing(6);
        layout->addWidget(name);
        layout->addWidget(words);
        layout->addSpacing(8);
        layout->addWidget(choose, 0, Qt::AlignHCenter);
    }

    // something that can be dropped is over the window
    void setLit(bool lit)
    {
        m_lit = lit;
        update();
    }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        const Theme::Surfaces &s = Theme::surfaces(Theme::isDark(this));
        const QColor lit = Ui::accent(this);
        const QRectF r = QRectF(rect()).adjusted(1, 1, -1, -1);
        QColor fill = s.card;
        if (m_lit) {
            fill = QColor::fromRgbF((fill.redF() + lit.redF() * 0.14) / 1.14,
                                    (fill.greenF() + lit.greenF() * 0.14) / 1.14,
                                    (fill.blueF() + lit.blueF() * 0.14) / 1.14);
        } else if (underMouse()) {
            fill = s.hover;
        }
        QPen edge(m_lit ? lit : s.text3, m_lit ? 1.8 : 1.2, Qt::CustomDashLine, Qt::RoundCap);
        edge.setDashPattern({4, 4});
        p.setPen(edge);
        p.setBrush(fill);
        p.drawRoundedRect(r, 14, 14);
    }
    void enterEvent(QEnterEvent *event) override
    {
        QAbstractButton::enterEvent(event);
        update();
    }
    void leaveEvent(QEvent *event) override
    {
        QAbstractButton::leaveEvent(event);
        update();
    }

private:
    bool m_lit = false;
};

} // namespace

QString SetupAssistant::configurationIn(const QMimeData *data)
{
    if (!data->hasUrls() || data->urls().size() != 1)
        return {};
    const QString path = data->urls().constFirst().toLocalFile();
    return looksLikeConfiguration(path) ? path : QString();
}

QString SetupAssistant::package(const QString &kind)
{
    if (kind == u"openvpn")
        return u"openvpn"_s;
    // one program speaks both
    if (kind == u"forti" || kind == u"cisco")
        return u"openconnect"_s;
    if (kind == u"ipsec")
        return u"strongswan"_s;
    // pppd, which macOS has
    if (kind == u"sonicwall")
        return u"ppp"_s;
    return {};
}

// Homebrew's own installer, when there is no Homebrew, and then the
// package: run in a Terminal window, where the person sees it and types
// their password, never by TunnelDeck itself.
QString SetupAssistant::installScript(const QString &kind)
{
    return u"#!/bin/sh\n"
           "# TunnelDeck: installs %1 with Homebrew (https://brew.sh)\n"
           "find_brew() { command -v brew || ls /opt/homebrew/bin/brew /usr/local/bin/brew 2>/dev/null | head -1; }\n"
           "if [ -z \"$(find_brew)\" ]; then\n"
           "  /bin/bash -c \"$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\""
           " || exit 1\n"
           "fi\n"
           "\"$(find_brew)\" install %1 || exit 1\n"
           "echo\n"
           "echo 'Done. Close this window and go back to TunnelDeck.'\n"_s.arg(package(kind));
}

SetupAssistant::SetupAssistant(SettingsStore *store, QWidget *parent) : QWidget(parent), m_store(store)
{
    setAcceptDrops(true);
    connect(m_store, &SettingsStore::toolsRead, this, &SetupAssistant::toolsRead);
    connect(m_store, &SettingsStore::checked, this, &SetupAssistant::checked);
    connect(m_store, &SettingsStore::ovpnStored, this, &SetupAssistant::ovpnStored);
    connect(m_store, &SettingsStore::secretsSaved, this, &SetupAssistant::secretsSaved);

    // ---- what every step starts with
    m_steps = new Ui::Steps(3);
    m_badge = new Ui::Badge(Icons::Name::Plus, QColor(0x0a84ff), QColor(0x5856d6), 52);
    m_title = new Ui::Text({}, 1.6, QFont::Bold);
    m_title->setAlignment(Qt::AlignCenter);
    m_title->setWordWrap(true);
    m_subtitle = new Ui::Text({}, 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    m_subtitle->setAlignment(Qt::AlignCenter);
    m_subtitle->setWordWrap(true);

    // ---- how the VPN came
    auto *start = new QWidget;
    auto *startLayout = new QVBoxLayout(start);
    startLayout->setContentsMargins(0, 0, 0, 0);
    startLayout->setSpacing(10);
    auto *choose = new Ui::Button(tr("Choose File…"), Ui::Button::Kind::Tinted);
    choose->setGlyph(Icons::Name::Folder);
    connect(choose, &QPushButton::clicked, this, &SetupAssistant::chooseFile);
    auto *drop = new DropZone(tr("Drop your configuration file here"),
                              tr("The .ovpn file you were sent by e-mail or downloaded."), choose);
    connect(drop, &QAbstractButton::clicked, this, &SetupAssistant::chooseFile);
    m_drop = drop;
    m_kinds[u"openvpn"_s] = choose;
    startLayout->addWidget(drop);
    auto *orPick = new Ui::Text(tr("Or pick the program you were told to install"), 0.92, QFont::Normal,
                                Ui::Text::Ink::Secondary);
    orPick->setAlignment(Qt::AlignCenter);
    startLayout->addSpacing(8);
    startLayout->addWidget(orPick);
    // two by two: four side by side would cut their names short
    auto *kinds = new QGridLayout;
    kinds->setSpacing(10);
    const QList<std::array<QString, 3>> programs{
        {u"forti"_s, u"FortiClient"_s, tr("For a FortiGate, by Fortinet")},
        {u"cisco"_s, u"Cisco Secure Client"_s, tr("Also called AnyConnect")},
        {u"ipsec"_s, u"IPsec"_s, tr("With a shared key, or PSK")},
        {u"sonicwall"_s, u"SonicWall"_s, tr("NetExtender or Mobile Connect")},
    };
    for (const auto &program : programs) {
        const QString kind = program[0];
        const Look l = look(kind);
        auto *card = new Ui::OptionCard(l.icon, l.from, l.to, program[1], program[2]);
        connect(card, &QAbstractButton::clicked, this, [this, kind] { this->choose(kind); });
        m_kinds[kind] = card;
        const int at = kinds->count();
        kinds->addWidget(card, at / 2, at % 2);
    }
    startLayout->addLayout(kinds);

    // ---- the least it needs
    auto *details = new QWidget;
    auto *detailsLayout = new QVBoxLayout(details);
    detailsLayout->setContentsMargins(0, 0, 0, 0);
    detailsLayout->setSpacing(10);
    m_alert = new Ui::Card;
    m_alert->setToneFill(Tone::Failed);
    m_alertText = new Ui::Text({}, 0.95);
    m_alertText->setWordWrap(true);
    auto *alertLayout = new QHBoxLayout(m_alert);
    alertLayout->setContentsMargins(14, 12, 14, 12);
    alertLayout->setSpacing(10);
    alertLayout->addWidget(new Ui::Badge(Icons::Name::Warning, QColor(0xff5e57), QColor(0xff2d55), 26), 0,
                           Qt::AlignTop);
    alertLayout->addWidget(m_alertText, 1);
    detailsLayout->addWidget(m_alert);

    auto *card = new Ui::Card;
    card->setRadius(14);
    auto *cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(18, 16, 18, 18);
    cardLayout->setSpacing(12);
    // the connection as the list will show it, while it is being named
    m_avatar = new Ui::Avatar(44);
    m_previewName = new Ui::Text({}, 1.12, QFont::DemiBold);
    m_previewKind = new Ui::Text({}, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
    auto *names = new QVBoxLayout;
    names->setSpacing(1);
    names->addWidget(m_previewName);
    names->addWidget(m_previewKind);
    auto *head = new QHBoxLayout;
    head->setSpacing(12);
    head->addWidget(m_avatar);
    head->addLayout(names, 1);
    cardLayout->addLayout(head);
    m_chips = new QWidget;
    m_chipsLayout = new Ui::FlowLayout(m_chips, 6);
    m_chipsLayout->setContentsMargins(0, 0, 0, 0);
    cardLayout->addWidget(m_chips);
    m_creds = new Ui::Text({}, 0.9, QFont::Normal, Ui::Text::Ink::Faint);
    m_creds->setWordWrap(true);
    cardLayout->addWidget(m_creds);
    cardLayout->addWidget(new Rule);
    m_grid = new QGridLayout;
    m_grid->setHorizontalSpacing(12);
    m_grid->setVerticalSpacing(5);
    m_grid->setColumnMinimumWidth(0, 96);
    m_grid->setColumnStretch(1, 1);
    cardLayout->addLayout(m_grid);
    detailsLayout->addWidget(card);

    // ---- what goes through it
    auto *trafficPage = new QWidget;
    auto *trafficLayout = new QVBoxLayout(trafficPage);
    trafficLayout->setContentsMargins(0, 0, 0, 0);
    trafficLayout->setSpacing(10);
    m_traffic = new Ui::OptionGroup(this);
    auto *automatic = new Ui::OptionCard(Icons::Name::Route, QColor(0x34c759), QColor(0x30b0c7), tr("Automatic"),
                                         tr("Only what the server points to, most often the company's own "
                                            "addresses. The rest stays on your network."));
    automatic->setTag(tr("Recommended"));
    auto *everything = new Ui::OptionCard(Icons::Name::Globe, QColor(0x0a84ff), QColor(0x5856d6), tr("Everything"),
                                          tr("All you do on the internet goes through the VPN while it is "
                                             "connected."));
    auto *some = new Ui::OptionCard(Icons::Name::Server, QColor(0xff9f0a), QColor(0xff6b3d), tr("Only some networks"),
                                    tr("The ones you list, whatever the server says. For someone who was given "
                                       "the list."));
    m_routes = new Ui::Field(u"10.1.0.0/16, 192.168.20.0/24"_s);
    m_routes->setMono(true);
    m_routes->edit()->setAccessibleName(tr("Networks"));
    connect(m_routes->edit(), &QLineEdit::returnPressed, this, &SetupAssistant::next);
    connect(m_routes, &Ui::Field::textEdited, this, [this] {
        m_routes->setProblem(false);
        clearProblem();
    });
    // with the credentials in 1Password, the list is the item's
    m_routesItem = new Ui::Text(tr("The networks are the ones in the item's routes field."), 0.92, QFont::Normal,
                                Ui::Text::Ink::Secondary);
    m_routesItem->setWordWrap(true);
    m_routesItem->hide();
    auto *listed = new QWidget;
    auto *listedLayout = new QVBoxLayout(listed);
    listedLayout->setContentsMargins(0, 0, 0, 0);
    listedLayout->addWidget(m_routes);
    listedLayout->addWidget(m_routesItem);
    some->setExtra(listed);
    for (Ui::OptionCard *c : {automatic, everything, some}) {
        m_traffic->add(c);
        trafficLayout->addWidget(c);
    }
    m_routesProblem = new Ui::Text({}, 0.92);
    m_routesProblem->setTone(Tone::Failed);
    m_routesProblem->setWordWrap(true);
    trafficLayout->addWidget(m_routesProblem);
    connect(m_traffic, &Ui::OptionGroup::currentChanged, this, [this](int index) {
        clearProblem();
        if (index == 2 && !m_op)
            m_routes->edit()->setFocus();
    });

    // ---- the program this computer lacks
    auto *prepare = new QWidget;
    auto *prepareLayout = new QVBoxLayout(prepare);
    prepareLayout->setContentsMargins(0, 0, 0, 0);
    prepareLayout->setSpacing(10);
    auto *lack = new Ui::Card;
    lack->setRadius(14);
    auto *lackLayout = new QVBoxLayout(lack);
    lackLayout->setContentsMargins(18, 16, 18, 16);
    lackLayout->setSpacing(12);
    m_prepareText = new Ui::Text({}, 0.97, QFont::Normal, Ui::Text::Ink::Secondary);
    m_prepareText->setWordWrap(true);
    m_command = new Ui::CodeBlock;
    m_terminal = new Ui::Button(tr("Install in Terminal…"), Ui::Button::Kind::Primary);
    connect(m_terminal, &QPushButton::clicked, this, &SetupAssistant::openTerminal);
    m_again = new Ui::Button(tr("Check Again"));
    m_again->setGlyph(Icons::Name::Refresh);
    connect(m_again, &QPushButton::clicked, this, [this] {
        m_quiet = false;
        m_waitingTools = true;
        m_store->readTools();
    });
    m_prepareNote = new Ui::Text({}, 0.92);
    m_prepareNote->setWordWrap(true);
    auto *prepareButtons = new QHBoxLayout;
    prepareButtons->setSpacing(8);
#ifdef Q_OS_MACOS
    prepareButtons->addWidget(m_terminal);
#else
    m_terminal->setParent(this);
    m_terminal->hide();
#endif
    prepareButtons->addWidget(m_again);
    prepareButtons->addStretch(1);
    lackLayout->addWidget(m_prepareText);
#ifdef Q_OS_MACOS
    // said before the click: a window that asks for a password, and shows nothing of what is typed, is what
    // people are told to run from
    auto *steps = new Ui::Text(tr("When you click Install in Terminal:\n"
                                  "1. A window called Terminal opens, with the command below already typed.\n"
                                  "2. It may ask for this Mac's password. Nothing shows while you type it, not even "
                                  "dots: that is how the Terminal is. Press Return at the end.\n"
                                  "3. When it is done, this page goes on by itself."),
                               0.92, QFont::Normal, Ui::Text::Ink::Secondary);
    steps->setWordWrap(true);
    steps->setObjectName(u"installSteps"_s);
    lackLayout->addWidget(steps);
#endif
    lackLayout->addWidget(m_command);
    lackLayout->addLayout(prepareButtons);
    lackLayout->addWidget(m_prepareNote);
    prepareLayout->addWidget(lack);
    m_anyway = new Ui::Button(tr("Add It Without the Program"), Ui::Button::Kind::Link);
    m_anyway->setToolTip(tr("The connection is saved, and connects once the program is there"));
    connect(m_anyway, &QPushButton::clicked, this, &SetupAssistant::save);
    prepareLayout->addWidget(m_anyway, 0, Qt::AlignHCenter);
    m_poll.setInterval(4000);
    connect(&m_poll, &QTimer::timeout, this, [this] {
        if (m_step != Step::Prepare || m_waitingTools)
            return;
        m_quiet = true;
        m_waitingTools = true;
        m_store->readTools();
    });

    m_pages[int(Step::Start)] = start;
    m_pages[int(Step::Details)] = details;
    m_pages[int(Step::Traffic)] = trafficPage;
    m_pages[int(Step::Prepare)] = prepare;

    // ---- the column, in the middle of whatever room there is
    auto *column = new QWidget;
    m_column = column;
    column->setMaximumWidth(Column);
    auto *columnLayout = new QVBoxLayout(column);
    columnLayout->setContentsMargins(0, 0, 0, 0);
    columnLayout->setSpacing(0);
    columnLayout->addWidget(m_steps, 0, Qt::AlignHCenter);
    columnLayout->addSpacing(18);
    columnLayout->addWidget(m_badge, 0, Qt::AlignHCenter);
    columnLayout->addSpacing(12);
    columnLayout->addWidget(m_title);
    columnLayout->addSpacing(4);
    columnLayout->addWidget(m_subtitle);
    columnLayout->addSpacing(20);
    for (QWidget *page : m_pages)
        columnLayout->addWidget(page);
    auto *inside = new QWidget;
    auto *across = new QHBoxLayout;
    across->setContentsMargins(0, 0, 0, 0);
    across->addStretch(1);
    across->addWidget(column, 100);
    across->addStretch(1);
    auto *down = new QVBoxLayout(inside);
    down->setContentsMargins(24, 22, 24, 16);
    down->addStretch(2);
    down->addLayout(across);
    down->addStretch(3);
    auto *area = new QScrollArea;
    area->setWidget(inside);
    area->setWidgetResizable(true);
    area->setFrameShape(QFrame::NoFrame);
    area->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    area->viewport()->setAutoFillBackground(false);
    inside->setAutoFillBackground(false);

    // ---- always in the same place
    m_manual = new Ui::Button(tr("Set Up Manually…"), Ui::Button::Kind::Link);
    m_manual->setToolTip(tr("Every field, for someone who knows the networks and the proposals"));
    connect(m_manual, &QPushButton::clicked, this, &SetupAssistant::manualRequested);
    m_cancel = new Ui::Button(tr("Cancel"));
    connect(m_cancel, &QPushButton::clicked, this, [this] {
        restart();
        emit cancelled();
    });
    m_back = new Ui::Button(tr("Back"));
    connect(m_back, &QPushButton::clicked, this, &SetupAssistant::back);
    m_continue = new Ui::Button(tr("Continue"), Ui::Button::Kind::Primary);
    connect(m_continue, &QPushButton::clicked, this, &SetupAssistant::next);
    auto *footer = new QHBoxLayout;
    footer->setContentsMargins(22, 12, 22, 14);
    footer->setSpacing(8);
    footer->addWidget(m_manual);
    footer->addStretch(1);
    footer->addWidget(m_cancel);
    footer->addWidget(m_back);
    footer->addWidget(m_continue);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    layout->addWidget(area, 1);
    layout->addWidget(new Rule);
    layout->addLayout(footer);

    restart();
}

void SetupAssistant::setData(const QJsonObject &editable)
{
    m_data = editable;
}

QString SetupAssistant::title() const
{
    return m_title->text();
}

QString SetupAssistant::text(const QString &name) const
{
    Ui::Field *f = m_fields.value(name);
    return f ? f->text().trimmed() : QString();
}

void SetupAssistant::restart()
{
    m_kind.clear();
    m_file.clear();
    m_inspected = {};
    m_noteText.clear();
    m_savedId.clear();
    m_op = false;
    ++m_checkToken;
    ++m_storeToken;
    m_storing = {};
    m_waitingTools = false;
    m_wasMissing = false;
    ++m_token;
    m_traffic->setCurrent(0);
    m_routes->setText({});
    go(Step::Start);
}

void SetupAssistant::go(Step step)
{
    // the next question comes in softly, where the last one was
    if (step != m_step && m_animated && isVisible() && !Platform::reducesMotion()) {
        auto *fade = new QGraphicsOpacityEffect(m_column);
        m_column->setGraphicsEffect(fade);
        auto *motion = new QPropertyAnimation(fade, "opacity", fade);
        motion->setDuration(180);
        motion->setStartValue(0.0);
        motion->setEndValue(1.0);
        motion->setEasingCurve(QEasingCurve::OutCubic);
        // the effect goes with it: text drawn through one is less sharp
        connect(motion, &QPropertyAnimation::finished, m_column, [this, fade] {
            if (m_column->graphicsEffect() == fade)
                m_column->setGraphicsEffect(nullptr);
        });
        motion->start();
    }
    m_step = step;
    for (int i = 0; i < 4; ++i)
        m_pages[i]->setVisible(i == int(step));
    clearProblem();
    m_poll.stop();
    m_steps->setVisible(step != Step::Prepare);
    m_steps->setCurrent(int(step));
    m_manual->setVisible(step == Step::Start);
    m_back->setVisible(step != Step::Start);
    m_continue->setVisible(step == Step::Details || step == Step::Traffic);
    m_continue->setEnabled(true);
    m_continue->setText(step == Step::Traffic ? tr("Add Connection") : tr("Continue"));
    const Look l = look(m_kind);
    switch (step) {
    case Step::Start:
        m_badge->set(Icons::Name::Shield, QColor(0x0a84ff), QColor(0x5856d6));
        m_title->setText(tr("Add a VPN"));
        m_subtitle->setText(tr("Start with what you were given by whoever takes care of the network."));
        break;
    case Step::Details:
        m_badge->set(l.icon, l.from, l.to);
        m_title->setText(m_kind == u"openvpn" ? tr("Your configuration") : tr("Your account"));
        describeDetails();
        break;
    case Step::Traffic:
        m_badge->set(Icons::Name::Route, QColor(0x34c759), QColor(0x30b0c7));
        m_routes->setVisible(!m_op);
        m_routesItem->setVisible(m_op);
        m_title->setText(tr("What goes through the VPN?"));
        m_subtitle->setText(tr("You can change it later, in the connection's Configuration."));
        break;
    case Step::Prepare:
        m_badge->set(Icons::Name::Wrench, QColor(0xff9f0a), QColor(0xff6b3d));
        m_title->setText(tr("One more program"));
        m_subtitle->setText(tr("TunnelDeck drives the VPN programs that already exist, and this computer lacks the "
                               "one this connection needs."));
        break;
    }
}

void SetupAssistant::clearProblem()
{
    m_problemText.clear();
    m_alert->hide();
    m_routesProblem->hide();
    m_prepareNote->hide();
    for (Ui::Text *t : std::as_const(m_problems))
        t->hide();
}

// under the field it is about, or wherever the step says such things
void SetupAssistant::fail(const QString &text, const QString &field)
{
    clearProblem();
    m_problemText = text;
    if (Ui::Text *under = m_problems.value(field)) {
        under->setText(text);
        under->show();
        if (Ui::Field *f = m_fields.value(field)) {
            f->setProblem(true);
            f->edit()->setFocus();
        }
    } else if (m_step == Step::Traffic) {
        m_routesProblem->setText(text);
        m_routesProblem->show();
    } else if (m_step == Step::Prepare) {
        m_prepareNote->setTone(Tone::Failed);
        m_prepareNote->setText(text);
        m_prepareNote->show();
    } else {
        m_alertText->setText(text);
        m_alert->show();
    }
}

void SetupAssistant::fillPreview()
{
    const QString name = text(u"name"_s);
    m_previewName->setText(name.isEmpty() ? tr("New connection") : name);
    m_previewName->setInk(name.isEmpty() ? Ui::Text::Ink::Faint : Ui::Text::Ink::Primary);
    const QString initials = Theme::initials(name);
    m_avatar->set(initials.isEmpty() ? u"+"_s : initials, slug(name), name.isEmpty());
}

Ui::Field *SetupAssistant::addField(const QString &name, const QString &label, const QString &placeholder,
                                    const QString &hint, bool secret)
{
    const int row = m_grid->rowCount();
    auto *words = new Ui::Text(label, 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    words->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    auto *field = new Ui::Field(placeholder);
    field->setObjectName(name);
    field->edit()->setAccessibleName(label);
    if (secret) {
        QLineEdit *edit = field->edit();
        edit->setEchoMode(QLineEdit::Password);
        edit->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
        const QColor ink = Theme::surfaces(Theme::isDark(this)).text2;
        QAction *show = edit->addAction(Icons::icon(Icons::Name::Eye, ink, 15), QLineEdit::TrailingPosition);
        show->setCheckable(true);
        show->setToolTip(tr("Show"));
        connect(show, &QAction::toggled, edit,
                [edit](bool on) { edit->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password); });
    }
    connect(field->edit(), &QLineEdit::returnPressed, this, &SetupAssistant::next);
    connect(field->edit(), &QLineEdit::textChanged, this, [this, field, name] {
        field->setProblem(false);
        Ui::Text *under = m_problems.value(name);
        if (under && !under->isHidden())
            clearProblem();
        if (name == u"name")
            fillPreview();
    });
    m_grid->addWidget(words, row, 0);
    m_grid->addWidget(field, row, 1);
    int next = row + 1;
    if (!hint.isEmpty()) {
        auto *note = new Ui::Text(hint, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
        note->setWordWrap(true);
        m_grid->addWidget(note, next++, 1);
    }
    auto *problem = new Ui::Text({}, 0.9);
    problem->setTone(Tone::Failed);
    problem->setWordWrap(true);
    problem->hide();
    m_grid->addWidget(problem, next++, 1);
    m_grid->addItem(new QSpacerItem(0, 4, QSizePolicy::Minimum, QSizePolicy::Fixed), next, 1);
    m_fields[name] = field;
    m_problems[name] = problem;
    return field;
}

// what the step says under its title: where the credentials go
void SetupAssistant::describeDetails()
{
    m_subtitle->setText(m_op ? tr("1Password keeps the user name and the password: TunnelDeck reads the item each "
                                  "time it connects, and keeps neither.")
                             : m_kind == u"cisco"
                             ? tr("You sign in on your company's page, inside TunnelDeck. With the account here, "
                                  "it fills the page in for you.")
                             : tr("As they were given to you. The password is kept in this computer's keychain."));
}

void SetupAssistant::buildDetails(bool keep)
{
    const QString typed = keep ? text(u"name"_s) : QString();
    const QString address = keep ? text(u"address"_s) : QString();
    m_fields.clear();
    m_problems.clear();
    m_source = nullptr;
    m_check = nullptr;
    m_checkText = nullptr;
    ++m_checkToken;
    Ui::clear(m_grid);
    if (!keep)
        Ui::clear(m_chipsLayout);
    Ui::Field *name = addField(u"name"_s, tr("Name"), tr("Work"));
    // a configuration that asks for no user name has nothing to keep anywhere
    const bool asks = m_kind != u"openvpn" || m_inspected[u"needs_auth"_s].toBool();
    if (!asks)
        m_op = false;
    if (asks && m_data.value(u"onepassword_on"_s).toBool()) {
        const int row = m_grid->rowCount();
        auto *words = new Ui::Text(tr("Credentials"), 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
        words->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
        m_source = new Ui::Segmented({u"1Password"_s, tr("This Computer")});
        m_source->setAccessibleName(tr("Credentials"));
        m_source->setCurrent(m_op ? 0 : 1);
        connect(m_source, &Ui::Segmented::currentChanged, this, [this](int index) {
            if (m_op == (index == 0))
                return;
            m_op = index == 0;
            // not from inside the control that is about to go
            QTimer::singleShot(0, this, [this] {
                buildDetails(true);
                describeDetails();
                clearProblem();
            });
        });
        m_grid->addWidget(words, row, 0);
        m_grid->addWidget(m_source, row, 1, Qt::AlignLeft);
        m_grid->addItem(new QSpacerItem(0, 6, QSizePolicy::Minimum, QSizePolicy::Fixed), row + 1, 1);
    }
    if (m_op) {
        if (m_kind == u"openvpn")
            name->setText(m_inspected[u"name"_s].toString());
        if (m_kind == u"cisco")
            addField(u"address"_s, tr("Address"), u"vpn.example.com/STAFF"_s,
                     tr("The server's, with the part after the slash."));
        addField(u"vault"_s, tr("Vault"), tr("Work"));
        addField(u"item"_s, tr("Item"), tr("VPN Acme"),
                 m_kind == u"openvpn" ? tr("Its fields: username and password. The configuration is attached to it "
                                           "when the connection is added, and read from there.")
                 : m_kind == u"cisco" ? tr("Its fields: username and password.")
                 : m_kind == u"ipsec" ? tr("Its fields: host, username, password and psk.")
                 : m_kind == u"sonicwall"
                     ? tr("Its fields: host, username, password and domain. With a one-time password field, the "
                          "code of the authenticator app is read from it too.")
                                      : tr("Its fields: host, username and password, and port when it is not 443."));
        m_check = new Ui::Button(tr("Read the Item"), Ui::Button::Kind::Tinted);
        m_check->setGlyph(Icons::Name::Key);
        connect(m_check, &QPushButton::clicked, this, &SetupAssistant::checkItem);
        m_checkText = new Ui::Text(tr("Says whether the item has what the connection needs, never what is in it. "
                                      "1Password may ask you to approve."),
                                   0.88, QFont::Normal, Ui::Text::Ink::Faint);
        m_checkText->setWordWrap(true);
        const int row = m_grid->rowCount();
        // room around the button: what it says stands apart from it
        m_grid->addItem(new QSpacerItem(0, 4, QSizePolicy::Minimum, QSizePolicy::Fixed), row, 1);
        m_grid->addWidget(m_check, row + 1, 1, Qt::AlignLeft);
        m_grid->addItem(new QSpacerItem(0, 6, QSizePolicy::Minimum, QSizePolicy::Fixed), row + 2, 1);
        m_grid->addWidget(m_checkText, row + 3, 1);
    } else if (m_kind == u"openvpn") {
        name->setText(m_inspected[u"name"_s].toString());
        if (m_inspected[u"needs_auth"_s].toBool()) {
            addField(u"username"_s, tr("User name"), {});
            addField(u"password"_s, tr("Password"), {}, {}, true);
        }
    } else if (m_kind == u"forti") {
        addField(u"address"_s, tr("Address"), u"vpn.example.com"_s,
                 tr("The server's. A port goes after a colon: vpn.example.com:10443."));
        addField(u"username"_s, tr("User name"), {});
        addField(u"password"_s, tr("Password"), {}, {}, true);
    } else if (m_kind == u"sonicwall") {
        addField(u"address"_s, tr("Address"), u"vpn.example.com"_s,
                 tr("The server's. A port goes after a colon: vpn.example.com:4433."));
        addField(u"username"_s, tr("User name"), {});
        addField(u"password"_s, tr("Password"), {},
                 tr("The code of the authenticator app, when the server wants one, is asked as it connects."), true);
        addField(u"domain"_s, tr("Domain"), u"LocalDomain"_s,
                 tr("The one NetExtender or Mobile Connect asks for, written the same way."));
    } else if (m_kind == u"cisco") {
        addField(u"address"_s, tr("Address"), u"vpn.example.com/STAFF"_s,
                 tr("The server's, with the part after the slash."));
        addField(u"username"_s, tr("Account"), u"you@example.com"_s, tr("The one you sign in to work with."));
        addField(u"password"_s, tr("Password"), {}, tr("Optional: without it you type it on the sign-in page."), true);
    } else if (m_kind == u"ipsec") {
        addField(u"address"_s, tr("Address"), u"vpn.example.com"_s);
        addField(u"username"_s, tr("User name"), {});
        addField(u"password"_s, tr("Password"), {}, {}, true);
        addField(u"psk"_s, tr("Shared key"), {}, tr("Also called pre-shared key or PSK: the same for everyone."), true);
    }
    m_previewKind->setText(look(m_kind).name);
    if (keep) {
        name->setText(typed);
        if (Ui::Field *f = m_fields.value(u"address"_s))
            f->setText(address);
    } else {
        m_chips->hide();
        m_creds->hide();
    }
    fillPreview();
    const QString first = m_op ? u"vault"_s : m_kind == u"openvpn" ? u"username"_s : u"name"_s;
    if (Ui::Field *f = m_fields.value(name->text().isEmpty() ? u"name"_s : first))
        f->edit()->setFocus();
}

QString SetupAssistant::checkNote() const
{
    return m_checkText ? m_checkText->text() : QString();
}

// Asks 1Password for the item, to say now what would only show when
// connecting: a name mistyped, a field that is not there.
void SetupAssistant::checkItem()
{
    for (const QString &field : {u"vault"_s, u"item"_s}) {
        if (text(field).isEmpty()) {
            fail(field == u"vault" ? tr("The vault's name is needed.") : tr("The item's name is needed."), field);
            return;
        }
    }
    clearProblem();
    m_check->setEnabled(false);
    m_checkText->setTone(Tone::Busy);
    m_checkText->setText(tr("Reading the item… 1Password may ask you to approve."));
    m_store->check(++m_checkToken, profile());
}

void SetupAssistant::checked(int token, const QJsonObject &result)
{
    if (token != m_checkToken || !m_check)
        return;
    m_check->setEnabled(true);
    if (!result[u"ok"_s].toBool()) {
        m_checkText->setTone(Tone::Failed);
        m_checkText->setText(ServiceText::translate(result[u"error"_s].toString()));
        return;
    }
    const QString title = result[u"title"_s].toString();
    QStringList lacking;
    for (const QJsonValue &v : result[u"fields"_s].toArray()) {
        if (v[u"required"_s].toBool() && v[u"found"_s].toString().isEmpty())
            lacking.append(v[u"name"_s].toString());
    }
    const QString problem = result[u"problem"_s].toString();
    if (!lacking.isEmpty()) {
        m_checkText->setTone(Tone::Failed);
        m_checkText->setText(tr("%1 was read, but it lacks: %2.").arg(title, lacking.join(u", "_s)));
    } else if (!problem.isEmpty()) {
        m_checkText->setTone(Tone::Failed);
        m_checkText->setText(tr("%1 was read, but it would not connect: %2")
                                 .arg(title, ServiceText::translate(problem)));
    } else if (m_kind == u"openvpn" && !result[u"configurations"_s].toArray().isEmpty()) {
        // the configuration is the one that was dropped here: the item's goes
        m_checkText->setTone(Tone::Warning);
        m_checkText->setText(tr("%1 was read: it has what this connection needs. The configuration it already has "
                                "is replaced by this one.")
                                 .arg(title));
    } else {
        m_checkText->setTone(Tone::Up);
        m_checkText->setText(tr("%1 was read: it has what this connection needs.").arg(title));
    }
}

void SetupAssistant::choose(const QString &kind)
{
    m_op = m_data.value(u"onepassword_on"_s).toBool();
    m_kind = kind;
    m_file.clear();
    m_inspected = {};
    m_noteText.clear();
    buildDetails();
    go(Step::Details);
}

void SetupAssistant::chooseFile()
{
    const QString start = QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
    const QString file = QFileDialog::getOpenFileName(this, tr("Choose the Configuration"), start,
                                                      tr("OpenVPN configurations (*.ovpn *.conf);;All files (*)"));
    if (!file.isEmpty())
        offerFile(file);
}

void SetupAssistant::offerFile(const QString &path)
{
    const QJsonObject found = m_store->inspectOvpn(path);
    m_op = m_data.value(u"onepassword_on"_s).toBool();
    m_kind = u"openvpn"_s;
    m_file = path;
    m_inspected = found;
    m_noteText.clear();
    buildDetails();
    go(Step::Details);
    if (!found[u"ok"_s].toBool()) {
        fail(tr("This file could not be read: %1").arg(ServiceText::translate(found[u"error"_s].toString())));
        m_continue->setEnabled(false);
        return;
    }
    QStringList facts;
    const auto chip = [this](Icons::Name icon, const QString &words, bool mono) {
        auto *c = new Ui::Chip;
        c->set(icon, words, mono);
        m_chipsLayout->addWidget(c);
    };
    if (const QString server = found[u"server"_s].toString(); !server.isEmpty()) {
        facts.append(tr("It connects to %1.").arg(server));
        chip(Icons::Name::Server, server, true);
    }
    if (const QJsonArray embedded = found[u"embedded"_s].toArray(); !embedded.isEmpty()) {
        const QString words = tr("%n file(s) that came with it included", nullptr, int(embedded.size()));
        facts.append(words + u'.');
        chip(Icons::Name::Document, words, false);
    }
    m_chips->setVisible(m_chipsLayout->count() > 0);
    if (found[u"has_credentials"_s].toBool()) {
        const QString words = tr("The user name and password written in it are not used: type them here.");
        facts.append(words);
        m_creds->setText(words);
        m_creds->show();
    }
    m_noteText = facts.join(u' ');

    const QJsonArray missing = found[u"missing"_s].toArray();
    if (!missing.isEmpty()) {
        QStringList names;
        for (const QJsonValue &v : missing)
            names.append(v.toString());
        fail(tr("This configuration needs other files that came with it: %1. Put them in the same folder as it and "
                "choose it again.")
                 .arg(names.join(u", "_s)));
        m_continue->setEnabled(false);
    } else if (const QString problem = found[u"problem"_s].toString(); !problem.isEmpty()) {
        fail(tr("TunnelDeck cannot use this configuration: %1").arg(ServiceText::translate(problem)));
        m_continue->setEnabled(false);
    }
}

bool SetupAssistant::checkDetails()
{
    const auto refuse = [this](const QString &field, const QString &why) {
        fail(why, field);
        return false;
    };
    const QString name = text(u"name"_s);
    if (name.isEmpty())
        return refuse(u"name"_s, tr("Give the connection a name."));
    for (const QJsonValue &p : m_data[u"profiles"_s].toArray()) {
        if (p[u"name"_s].toString().compare(name, Qt::CaseInsensitive) == 0)
            return refuse(u"name"_s, tr("There is a connection called %1 already.").arg(name));
    }
    if (m_fields.contains(u"address"_s)) {
        QString address = text(u"address"_s);
        address.remove(QRegularExpression(u"^https?://"_s, QRegularExpression::CaseInsensitiveOption));
        m_fields[u"address"_s]->setText(address);
        if (address.isEmpty())
            return refuse(u"address"_s, tr("The server's address is needed."));
        if (m_kind == u"cisco" && (!address.contains(u'/') || address.section(u'/', 1).isEmpty()))
            return refuse(u"address"_s, tr("The address needs the part after the slash, as in vpn.example.com/STAFF."));
        if (m_kind != u"cisco" && address.contains(u'/'))
            return refuse(u"address"_s, tr("Only the server's name or address, with nothing after it."));
    }
    if (m_op) {
        if (text(u"vault"_s).isEmpty())
            return refuse(u"vault"_s, tr("The vault's name is needed."));
        if (text(u"item"_s).isEmpty())
            return refuse(u"item"_s, tr("The item's name is needed."));
        return true;
    }
    const bool asksUser = m_fields.contains(u"username"_s);
    if (asksUser && text(u"username"_s).isEmpty())
        return refuse(u"username"_s,
                      m_kind == u"cisco" ? tr("The account is needed.") : tr("The user name is needed."));
    if (m_kind != u"cisco" && m_fields.contains(u"password"_s) && m_fields[u"password"_s]->text().isEmpty())
        return refuse(u"password"_s, tr("The password is needed."));
    if (m_kind == u"ipsec" && m_fields[u"psk"_s]->text().isEmpty())
        return refuse(u"psk"_s, tr("The shared key is needed."));
    if (m_kind == u"sonicwall" && text(u"domain"_s).isEmpty())
        return refuse(u"domain"_s, tr("The domain is needed."));
    return true;
}

void SetupAssistant::next()
{
    if (m_step == Step::Details) {
        if (!m_continue->isEnabled() || !checkDetails())
            return;
        go(Step::Traffic);
        return;
    }
    if (m_step == Step::Traffic) {
        if (m_traffic->current() == 2 && !m_op && m_routes->text().trimmed().isEmpty()) {
            m_routes->setProblem(true);
            fail(tr("List at least one network, such as 10.1.0.0/16."));
            return;
        }
        // before saving: whether this computer can run it
        m_continue->setEnabled(false);
        m_quiet = false;
        m_waitingTools = true;
        m_store->readTools();
    }
}

void SetupAssistant::back()
{
    switch (m_step) {
    case Step::Start:
        break;
    case Step::Details:
        restart();
        break;
    case Step::Traffic:
        go(Step::Details);
        break;
    case Step::Prepare:
        go(Step::Traffic);
        break;
    }
}

void SetupAssistant::toolsRead(const QJsonObject &result)
{
    if (!m_waitingTools)
        return;
    m_waitingTools = false;
    const bool quiet = std::exchange(m_quiet, false);
    bool known = false, found = false;
    for (const QJsonValue &v : result[u"tools"_s].toArray()) {
        if (v[u"stacks"_s].toArray().contains(m_kind)) {
            known = true;
            found = !v[u"path"_s].toString().isEmpty();
        }
    }
    // a list that could not be read says nothing: the connection is saved,
    // and says what it lacks when it connects
    if (found || !known) {
        if (found && m_wasMissing)
            emit toolFound();
        save();
        return;
    }
    m_wasMissing = true;
    // looked by itself and it is still not there: nothing new to say
    if (quiet)
        return;
    const bool again = m_step == Step::Prepare;
    const bool waiting = m_poll.isActive();
    go(Step::Prepare);
    const QString program = package(m_kind);
#ifdef Q_OS_MACOS
    m_prepareText->setText(tr("It is called %1, and it is free. TunnelDeck can install it for you with Homebrew, a "
                              "well-known installer of programs for the Mac, which it installs too if you do not "
                              "have it.")
                               .arg(program));
    m_command->setText(u"brew install %1"_s.arg(program));
#else
    m_prepareText->setText(tr("It is called %1, and it is free. Install it with your system's package manager, then "
                              "check again.")
                               .arg(program));
    m_command->setText(program);
#endif
    if (waiting)
        m_poll.start();
    if (again)
        fail(tr("%1 is not there yet.").arg(program));
}

void SetupAssistant::openTerminal()
{
#ifdef Q_OS_MACOS
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::TempLocation);
    const QString path = dir + u"/TunnelDeck install %1.command"_s.arg(package(m_kind));
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        fail(tr("The Terminal could not be opened. Copy the command and run it there."));
        return;
    }
    file.write(installScript(m_kind).toUtf8());
    file.close();
    file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    QProcess::startDetached(u"/usr/bin/open"_s, {path});
    clearProblem();
    m_prepareNote->setInk(Ui::Text::Ink::Secondary);
    m_prepareNote->setText(tr("Waiting for the Terminal to finish. This page goes on by itself."));
    m_prepareNote->show();
    m_poll.start();
#endif
}

QJsonObject SetupAssistant::profile() const
{
    QJsonObject fields;
    // a whole profile, as the form's: the id is made from the name when it is saved
    QJsonObject p{{u"id"_s, u""_s}, {u"name"_s, text(u"name"_s)}, {u"stack"_s, m_kind}};
    const QString address = text(u"address"_s);
    if (m_op) {
        // host, port, user name and networks are the item's
    } else if (m_kind == u"forti" || m_kind == u"sonicwall") {
        // a port after the last colon; an IPv6 address has more than one
        const bool port = address.count(u':') == 1;
        fields[u"host"_s] = port ? address.section(u':', 0, 0) : address;
        if (port)
            fields[u"port"_s] = address.section(u':', 1);
        if (m_kind == u"sonicwall")
            fields[u"domain"_s] = text(u"domain"_s);
    }
    if (m_kind == u"ipsec") {
        if (!m_op)
            fields[u"host"_s] = address;
        p[u"ike_version"_s] = 2;
        p[u"ike"_s] = u"aes256-sha256-modp2048"_s;
        p[u"esp"_s] = u"aes256-sha256"_s;
    } else if (m_kind == u"cisco") {
        p[u"server"_s] = address.section(u'/', 0, 0);
        p[u"usergroup"_s] = address.section(u'/', 1);
    }
    if (!text(u"username"_s).isEmpty())
        fields[u"username"_s] = text(u"username"_s);
    switch (m_traffic->current()) {
    case 0:
        p[u"routing"_s] = u"automatic"_s;
        break;
    case 1:
        p[u"routing"_s] = u"all"_s;
        break;
    default:
        if (!m_op)
            fields[u"routes"_s] = m_routes->text().trimmed();
        break;
    }
    // What an IPsec tunnel is asked to carry. Everything, for the server to
    // narrow down to what it gives, which is what gets followed; or the list.
    if (m_kind == u"ipsec" && !m_op)
        fields[u"subnet"_s] = fields.contains(u"routes"_s) ? fields[u"routes"_s].toString() : u"0.0.0.0/0"_s;
    QJsonObject credential{{u"source"_s, m_op ? u"1password"_s : u"local"_s}};
    if (m_op) {
        credential[u"vault"_s] = text(u"vault"_s);
        credential[u"item"_s] = text(u"item"_s);
    } else if (!fields.isEmpty()) {
        credential[u"fields"_s] = fields;
    }
    p[u"credential"_s] = credential;
    return p;
}

QJsonObject SetupAssistant::secrets() const
{
    QJsonObject out;
    for (const QString &name : {u"password"_s, u"psk"_s}) {
        Ui::Field *f = m_fields.value(name);
        if (f && !f->text().isEmpty())
            out[name] = f->text();
    }
    return out;
}

void SetupAssistant::save()
{
    QJsonObject p = profile();
    if (m_kind == u"openvpn" && m_op) {
        // into the item, where the connection reads it from: nothing is kept here
        if (!m_storing.isEmpty())
            return;
        m_storing = p;
        clearProblem();
        m_store->storeOvpn(++m_storeToken, p, m_file);
        return;
    }
    if (m_kind == u"openvpn") {
        // the copy TunnelDeck keeps: the file in Downloads may go any day
        const QJsonObject kept = m_store->adoptOvpn(m_file);
        if (!kept[u"ok"_s].toBool()) {
            go(Step::Traffic);
            fail(tr("The configuration could not be kept: %1")
                     .arg(ServiceText::translate(kept[u"error"_s].toString())));
            return;
        }
        p[u"ovpn_file"_s] = kept[u"path"_s].toString();
    }
    saveProfile(p);
}

void SetupAssistant::ovpnStored(int token, const QJsonObject &result)
{
    if (token != m_storeToken || m_storing.isEmpty())
        return;
    const QJsonObject p = std::exchange(m_storing, {});
    if (!result[u"ok"_s].toBool()) {
        go(Step::Details);
        fail(tr("The configuration was not stored in the item: %1")
                 .arg(ServiceText::translate(result[u"error"_s].toString())));
        return;
    }
    saveProfile(p);
}

void SetupAssistant::saveProfile(QJsonObject p)
{
    const QJsonObject result = m_store->putProfile(p, {});
    if (!result[u"ok"_s].toBool()) {
        const QString field = result[u"field"_s].toString();
        const bool network = field == u"routes" || field == u"fields";
        go(network ? Step::Traffic : Step::Details);
        if (network)
            m_routes->setProblem(true);
        fail(tr("Not added: %1").arg(ServiceText::translate(result[u"error"_s].toString())));
        return;
    }
    m_savedId = result[u"id"_s].toString();
    const QJsonObject kept = secrets();
    if (kept.isEmpty()) {
        const QString id = m_savedId;
        const bool now = !m_wasMissing;
        restart();
        emit finished(id, now);
        return;
    }
    m_store->putSecrets(++m_token, m_savedId, kept);
}

void SetupAssistant::secretsSaved(int token, const QJsonObject &result)
{
    if (token != m_token || m_savedId.isEmpty())
        return;
    const QString id = m_savedId;
    if (!result[u"ok"_s].toBool()) {
        const ServiceText::Vault vault = ServiceText::vault(result[u"error"_s].toString());
        if (vault != ServiceText::Vault::Fine) {
            const bool missing = vault == ServiceText::Vault::Missing;
            const auto mode = missing ? VaultPrompt::Mode::Create : VaultPrompt::Mode::Unlock;
            if (VaultPrompt::ask(m_store, mode, window())) {
                m_store->putSecrets(++m_token, id, secrets());
                return;
            }
        }
        // the connection is there: its Configuration takes the password
    }
    const bool now = !m_wasMissing;
    restart();
    emit finished(id, now);
}

void SetupAssistant::dragEnterEvent(QDragEnterEvent *event)
{
    if (configurationIn(event->mimeData()).isEmpty())
        return;
    event->acceptProposedAction();
    static_cast<DropZone *>(m_drop)->setLit(true);
}

void SetupAssistant::dragLeaveEvent(QDragLeaveEvent *event)
{
    QWidget::dragLeaveEvent(event);
    static_cast<DropZone *>(m_drop)->setLit(false);
}

void SetupAssistant::dropEvent(QDropEvent *event)
{
    static_cast<DropZone *>(m_drop)->setLit(false);
    const QString path = configurationIn(event->mimeData());
    if (path.isEmpty())
        return;
    event->acceptProposedAction();
    offerFile(path);
}

void SetupAssistant::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Escape) {
        m_cancel->click();
        return;
    }
    QWidget::keyPressEvent(event);
}
