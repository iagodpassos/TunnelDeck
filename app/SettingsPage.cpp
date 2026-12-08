#include "SettingsPage.h"

#include "Platform.h"
#include "Preferences.h"
#include "ServiceText.h"
#include "SettingsStore.h"
#include "ui/Widgets.h"

#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QRegularExpression>
#include <QScrollArea>
#include <QVBoxLayout>

using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

// An icon in a tone, following the theme.
class Glyph : public QLabel
{
public:
    Glyph(Icons::Name name, Tone tone)
    {
        setFixedSize(18, 18);
        set(name, tone);
    }

    void set(Icons::Name name, Tone tone)
    {
        m_name = name;
        m_tone = tone;
        paint();
    }

protected:
    void changeEvent(QEvent *event) override
    {
        QLabel::changeEvent(event);
        if (event->type() == QEvent::PaletteChange)
            paint();
    }

private:
    void paint()
    {
        const bool dark = Theme::isDark(this);
        const QColor c = m_tone == Tone::Idle ? Theme::surfaces(dark).text2 : Theme::ink(m_tone, dark);
        setPixmap(Icons::pixmap(m_name, c, 18, devicePixelRatioF() > 1 ? devicePixelRatioF() : 2.0));
    }

    Icons::Name m_name = Icons::Name::Info;
    Tone m_tone = Tone::Idle;
};

QWidget *scrolling(QWidget *inside)
{
    auto *area = new QScrollArea;
    area->setWidget(inside);
    area->setWidgetResizable(true);
    area->setFrameShape(QFrame::NoFrame);
    area->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    area->viewport()->setAutoFillBackground(false);
    inside->setAutoFillBackground(false);
    return area;
}

// A raised group with a title and a few words on what it is for.
Ui::Card *group(Icons::Name icon, const QString &title, const QString &intro, QVBoxLayout **inside)
{
    auto *card = new Ui::Card;
    card->setRadius(12);
    auto *layout = new QVBoxLayout(card);
    layout->setContentsMargins(18, 16, 18, 16);
    layout->setSpacing(10);
    auto *head = new QHBoxLayout;
    head->setSpacing(8);
    head->addWidget(new Glyph(icon, Tone::Idle));
    head->addWidget(new Ui::Text(title, 1.05, QFont::DemiBold), 1);
    layout->addLayout(head);
    if (!intro.isEmpty()) {
        auto *words = new Ui::Text(intro, 0.93, QFont::Normal, Ui::Text::Ink::Secondary);
        words->setWordWrap(true);
        layout->addWidget(words);
    }
    *inside = layout;
    return card;
}

Ui::Text *failure()
{
    auto *note = new Ui::Text({}, 0.92);
    note->setTone(Tone::Failed);
    note->setWordWrap(true);
    note->hide();
    return note;
}

bool isAddress(const QString &text)
{
    static const QRegularExpression dotted(u"^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$"_s);
    const QRegularExpressionMatch m = dotted.match(text);
    if (!m.hasMatch())
        return false;
    for (int i = 1; i <= 4; ++i) {
        if (m.captured(i).toInt() > 255)
            return false;
    }
    return true;
}

const Notice::Kind Kinds[] = {Notice::Kind::Input, Notice::Kind::Trouble, Notice::Kind::Back,
                              Notice::Kind::Activity};

} // namespace

SettingsPage::SettingsPage(SettingsStore *store, QWidget *parent)
    : QWidget(parent)
    , m_store(store)
{
    auto *inside = new QWidget;
    QVBoxLayout *opBox = nullptr;
    Ui::Card *op = group(Icons::Name::Key, tr("1Password"),
                         tr("TunnelDeck reads the credentials with 1Password's command line tool, op."), &opBox);
    m_opState = new Ui::Text;
    m_opState->setWordWrap(true);
    m_opState->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_opField = new Ui::Field;
    m_opField->setMono(true);
    m_opField->edit()->setAccessibleName(tr("Path of op"));
    connect(m_opField->edit(), &QLineEdit::editingFinished, this, &SettingsPage::saveOp);
    auto *choose = new Ui::Button(tr("Choose…"));
    choose->setGlyph(Icons::Name::Folder);
    connect(choose, &QPushButton::clicked, this, &SettingsPage::chooseOp);
    auto *row = new QHBoxLayout;
    row->setSpacing(8);
    row->addWidget(new Ui::Text(tr("Path"), 1.0, QFont::Normal, Ui::Text::Ink::Secondary));
    row->addWidget(m_opField, 1);
    row->addWidget(choose);
    auto *hint = new Ui::Text(tr("Apps do not see your shell's PATH. Leave it blank and TunnelDeck looks in "
                                 "/opt/homebrew/bin, /usr/local/bin and /usr/bin."),
                              0.88, QFont::Normal, Ui::Text::Ink::Faint);
    hint->setWordWrap(true);
    m_opNote = failure();
    opBox->addWidget(m_opState);
    opBox->addLayout(row);
    opBox->addWidget(hint);
    opBox->addWidget(m_opNote);

    QVBoxLayout *noticeBox = nullptr;
    Ui::Card *notices = group(Icons::Name::Bell, tr("Notifications"),
                              tr("Shown while you look elsewhere. A click on one leads to the right window."),
                              &noticeBox);
    const std::pair<QString, QString> kinds[] = {
        {tr("When a connection needs you"), tr("A one-time code, an approval in the authenticator app, a sign-in.")},
        {tr("When a connection fails or drops"), tr("Also when a session expires.")},
        {tr("When a connection is back"), tr("After it dropped.")},
        {tr("When a connection connects or disconnects"), tr("Without a sound.")},
    };
    for (int i = 0; i < 4; ++i) {
        auto *on = new Ui::Switch;
        on->setAccessibleName(kinds[i].first);
        connect(on, &QAbstractButton::toggled, this, [i](bool checked) { Preferences::setNotifies(Kinds[i], checked); });
        auto *words = new QVBoxLayout;
        words->setSpacing(1);
        words->addWidget(new Ui::Text(kinds[i].first));
        auto *more = new Ui::Text(kinds[i].second, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
        more->setWordWrap(true);
        words->addWidget(more);
        auto *line = new QHBoxLayout;
        line->setSpacing(12);
        line->addLayout(words, 1);
        line->addWidget(on, 0, Qt::AlignVCenter);
        noticeBox->addLayout(line);
        m_notify.append(on);
    }

    QVBoxLayout *iconBox = nullptr;
#ifdef Q_OS_MACOS
    const QString iconTitle = tr("Menu Bar Icon");
    // the menu bar has no menu of its own to give the right button
    const int clicks = 2;
#else
    const QString iconTitle = tr("Tray Icon");
    // the system's menu has the right button
    const int clicks = 1;
#endif
    Ui::Card *icon = group(Icons::Name::Pointer, iconTitle, tr("What a click on TunnelDeck's icon opens."), &iconBox);
    const QString clickNames[] = {tr("Click"), tr("Right click")};
    for (int i = 0; i < clicks; ++i) {
        auto *choice = new Ui::Segmented({tr("TunnelDeck Window"), tr("Quick Panel")});
        choice->setAccessibleDescription(clickNames[i]);
        connect(choice, &Ui::Segmented::currentChanged, this, [right = i == 1](int index) {
            Preferences::setOnClick(right, index == 1 ? Preferences::Click::Panel : Preferences::Click::Window);
        });
        auto *line = new QHBoxLayout;
        line->setSpacing(12);
        line->addWidget(new Ui::Text(clickNames[i]), 1);
        line->addWidget(choice);
        iconBox->addLayout(line);
        m_clicks.append(choice);
    }
#ifdef Q_OS_MACOS
    auto *control = new Ui::Text(tr("A click with the Control key held counts as a right click."), 0.88,
                                 QFont::Normal, Ui::Text::Ink::Faint);
    control->setWordWrap(true);
    iconBox->addWidget(control);
#endif

    QVBoxLayout *loginBox = nullptr;
    m_loginCard = group(Icons::Name::Power, tr("Startup"),
                        tr("Connections kept up in their hours are connected again only while TunnelDeck is open."),
                        &loginBox);
    m_login = new Ui::Switch;
    m_login->setAccessibleName(tr("Open TunnelDeck at login"));
    connect(m_login, &QAbstractButton::toggled, this, [this](bool on) {
        const QString error = Platform::setLoginItem(on);
        fillLogin();
        if (!error.isEmpty()) {
            m_loginNote->setText(tr("macOS did not allow it: %1").arg(error));
            m_loginNote->show();
        }
    });
    auto *loginLine = new QHBoxLayout;
    loginLine->setSpacing(12);
    loginLine->addWidget(new Ui::Text(tr("Open TunnelDeck at login")), 1);
    loginLine->addWidget(m_login, 0, Qt::AlignVCenter);
    m_loginNote = new Ui::Text({}, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
    m_loginNote->setWordWrap(true);
    m_loginNote->hide();
    m_loginOpen = new Ui::Button(tr("Open Login Items…"), Ui::Button::Kind::Link);
    m_loginOpen->setTone(std::nullopt);
    m_loginOpen->hide();
    connect(m_loginOpen, &QPushButton::clicked, this, [] { Platform::showLoginItems(); });
    loginBox->addLayout(loginLine);
    loginBox->addWidget(m_loginNote);
    loginBox->addWidget(m_loginOpen, 0, Qt::AlignLeft);

    QVBoxLayout *box = nullptr;
    Ui::Card *card = group(Icons::Name::Globe, tr("Always on the Local Network"),
                           tr("Addresses that always leave through the local network, whatever routes a VPN brings: "
                              "the DNS server at home, a printer, a NAS."),
                           &box);
    auto *chips = new QWidget;
    m_hostChips = new Ui::FlowLayout(chips, 6);
    m_noHosts = new Ui::Text(tr("None yet."), 0.95, QFont::Normal, Ui::Text::Ink::Faint);
    m_hostField = new Ui::Field(u"192.0.2.53"_s);
    m_hostField->setMono(true);
    m_hostField->setFixedWidth(200);
    m_hostField->edit()->setAccessibleName(tr("Address to keep local"));
    m_addHost = new Ui::Button(tr("Add"), Ui::Button::Kind::Tinted);
    m_addHost->setGlyph(Icons::Name::Plus);
    connect(m_addHost, &QPushButton::clicked, this, &SettingsPage::addHost);
    connect(m_hostField->edit(), &QLineEdit::returnPressed, this, &SettingsPage::addHost);
    auto *hostRow = new QHBoxLayout;
    hostRow->setSpacing(8);
    hostRow->addWidget(m_hostField);
    hostRow->addWidget(m_addHost);
    hostRow->addStretch(1);
    m_hostNote = failure();
    auto *later = new Ui::Text(tr("Connections already up keep what they had: this counts from the next time each "
                                  "one connects."),
                               0.88, QFont::Normal, Ui::Text::Ink::Faint);
    later->setWordWrap(true);
    box->addWidget(chips);
    box->addWidget(m_noHosts);
    box->addSpacing(4);
    box->addLayout(hostRow);
    box->addWidget(m_hostNote);
    box->addWidget(later);

    auto *intro = new Ui::Text(tr("For every connection. What is only one connection's is in its Configuration tab."),
                               1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    intro->setWordWrap(true);
    auto *layout = new QVBoxLayout(inside);
    layout->setContentsMargins(0, 0, 10, 12);
    layout->setSpacing(14);
    layout->addWidget(new Ui::Text(tr("Settings"), 1.65, QFont::Bold));
    layout->addWidget(intro);
    layout->addSpacing(2);
    layout->addWidget(op);
    layout->addWidget(icon);
    layout->addWidget(m_loginCard);
    layout->addWidget(notices);
    layout->addWidget(card);
    layout->addStretch(1);

    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->addWidget(scrolling(inside));
}

void SettingsPage::setData(const QJsonObject &editable)
{
    m_data = editable;
    m_settings = editable[u"settings"_s].toObject();
    fillHosts();
    fillOp();
    for (int i = 0; i < m_notify.size(); ++i)
        m_notify[i]->setCheckedQuietly(Preferences::notifies(Kinds[i]));
    for (int i = 0; i < m_clicks.size(); ++i)
        m_clicks[i]->setCurrent(Preferences::onClick(i == 1) == Preferences::Click::Panel ? 1 : 0);
    fillLogin();
}

void SettingsPage::fillLogin()
{
    // what the system has, which the user may have changed there
    const Platform::LoginItem state = Platform::loginItem();
    m_loginCard->setVisible(state != Platform::LoginItem::Unsupported);
    m_login->setCheckedQuietly(state == Platform::LoginItem::On || state == Platform::LoginItem::NeedsApproval);
    const bool approve = state == Platform::LoginItem::NeedsApproval;
    m_loginNote->setText(tr("It opens once you allow it in System Settings, under General and Login Items."));
    m_loginNote->setVisible(approve);
    m_loginOpen->setVisible(approve);
}

Ui::Segmented *SettingsPage::clickChoice(bool right) const
{
    return m_clicks.value(right ? 1 : 0);
}

QStringList SettingsPage::hosts() const
{
    QStringList out;
    for (const QJsonValue &v : m_settings[u"always_local_hosts"_s].toArray())
        out.append(v.toString());
    return out;
}

void SettingsPage::fillHosts()
{
    Ui::clear(m_hostChips);
    const QStringList all = hosts();
    for (const QString &host : all) {
        auto *chip = new Ui::Card;
        chip->setSurface(true);
        chip->setRadius(8);
        auto *words = new Ui::Text(host);
        words->setFont(Theme::mono(0.95));
        auto *drop = new Ui::IconButton(Icons::Name::Close, tr("Remove %1").arg(host));
        drop->setFixedSize(22, 22);
        connect(drop, &QAbstractButton::clicked, this, [this, host] { removeHost(host); });
        auto *layout = new QHBoxLayout(chip);
        layout->setContentsMargins(10, 3, 3, 3);
        layout->setSpacing(4);
        layout->addWidget(words);
        layout->addWidget(drop);
        m_hostChips->addWidget(chip);
    }
    m_noHosts->setVisible(all.isEmpty());
}

void SettingsPage::addHost()
{
    const QString host = m_hostField->text().trimmed();
    if (host.isEmpty())
        return;
    if (!isAddress(host)) {
        m_hostField->setProblem(true);
        m_hostNote->setText(tr("An IPv4 address, such as 192.0.2.53."));
        m_hostNote->show();
        return;
    }
    QStringList all = hosts();
    if (!all.contains(host))
        all.append(host);
    QJsonObject settings = m_settings;
    settings[u"always_local_hosts"_s] = QJsonArray::fromStringList(all);
    if (saveSettings(settings, m_hostNote)) {
        m_hostField->setText({});
        fillHosts();
    }
}

void SettingsPage::removeHost(const QString &host)
{
    QStringList all = hosts();
    all.removeAll(host);
    QJsonObject settings = m_settings;
    if (all.isEmpty())
        settings.remove(u"always_local_hosts"_s);
    else
        settings[u"always_local_hosts"_s] = QJsonArray::fromStringList(all);
    // later: the button that asked is in the chip that goes
    QMetaObject::invokeMethod(
        this, [this, settings] { if (saveSettings(settings, m_hostNote)) fillHosts(); }, Qt::QueuedConnection);
}

bool SettingsPage::saveSettings(const QJsonObject &settings, Ui::Text *note)
{
    const QJsonObject result = m_store->putSettings(settings);
    if (!result[u"ok"_s].toBool()) {
        const QString field = result[u"field"_s].toString();
        note->setText(field == u"op_path" ? tr("A full path, starting with /.")
                                          : ServiceText::translate(result[u"error"_s].toString()));
        note->show();
        return false;
    }
    note->hide();
    m_settings = settings;
    return true;
}

QString SettingsPage::opText() const
{
    return m_opState->text();
}

Ui::Switch *SettingsPage::notifySwitch(int kind) const
{
    return m_notify.value(kind);
}

void SettingsPage::fillOp()
{
    const QString set = m_settings[u"op_path"_s].toString();
    const QString found = m_data[u"op_found"_s].toString();
    m_opField->setText(set);
    m_opField->setProblem(false);
    m_opNote->hide();
    m_opField->edit()->setPlaceholderText(found.isEmpty() ? u"/opt/homebrew/bin/op"_s : found);
    if (!set.isEmpty()) {
        const bool runs = QFileInfo(set).isExecutable() && QFileInfo(set).isFile();
        m_opState->setTone(runs ? Tone::Up : Tone::Failed);
        m_opState->setText(runs ? tr("Using %1.").arg(set) : tr("There is nothing to run at %1.").arg(set));
    } else if (!found.isEmpty()) {
        m_opState->setTone(Tone::Up);
        m_opState->setText(tr("Found at %1.").arg(found));
    } else {
        m_opState->setTone(Tone::Warning);
        m_opState->setText(tr("Not found. Install 1Password's command line tool, or tell where it is."));
    }
}

void SettingsPage::saveOp()
{
    const QString path = m_opField->text().trimmed();
    if (path == m_settings[u"op_path"_s].toString())
        return;
    QJsonObject settings = m_settings;
    if (path.isEmpty())
        settings.remove(u"op_path"_s);
    else
        settings[u"op_path"_s] = path;
    if (saveSettings(settings, m_opNote))
        fillOp();
    else
        m_opField->setProblem(true);
}

void SettingsPage::chooseOp()
{
    const QString file = QFileDialog::getOpenFileName(this, tr("Choose 1Password's Command Line Tool"),
                                                      u"/opt/homebrew/bin"_s);
    if (file.isEmpty())
        return;
    m_opField->setText(file);
    saveOp();
}
