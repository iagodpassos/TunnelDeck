#include "SettingsPage.h"

#include "Describe.h"
#include "Platform.h"
#include "Preferences.h"
#include "ServiceText.h"
#include "SettingsStore.h"
#include "UpdateCheck.h"
#include "VaultPrompt.h"
#include "ui/Widgets.h"

#include <QDesktopServices>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QRegularExpression>
#include <QScrollArea>
#include <QUrl>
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

// what each choice of "Keep for" asks of the service; 0: for ever
constexpr int HistoryMonths[] = {3, 6, 12, 0};

QScrollArea *scrolling(QWidget *inside)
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
                         tr("Connections can read their credentials from 1Password items, with its command line "
                            "tool, op. Otherwise they are kept on this computer."),
                         &opBox);
    m_opSwitch = new Ui::Switch;
    m_opSwitch->setAccessibleName(tr("Read credentials from 1Password"));
    connect(m_opSwitch, &QAbstractButton::toggled, this, &SettingsPage::setOnePassword);
    auto *opWords = new QVBoxLayout;
    opWords->setSpacing(1);
    opWords->addWidget(new Ui::Text(tr("Read credentials from 1Password")));
    auto *opMore = new Ui::Text(tr("Each connection then chooses: an item in 1Password, or this computer."), 0.88,
                                QFont::Normal, Ui::Text::Ink::Faint);
    opMore->setWordWrap(true);
    opWords->addWidget(opMore);
    auto *opLine = new QHBoxLayout;
    opLine->setSpacing(12);
    opLine->addLayout(opWords, 1);
    opLine->addWidget(m_opSwitch, 0, Qt::AlignVCenter);
    m_opOff = new Ui::Text({}, 0.92);
    m_opOff->setTone(Tone::Warning);
    m_opOff->setWordWrap(true);
    m_opOff->hide();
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
    m_opDetails = new QWidget;
    auto *details = new QVBoxLayout(m_opDetails);
    details->setContentsMargins(0, 4, 0, 0);
    details->setSpacing(10);
    details->addWidget(m_opState);
    details->addLayout(row);
    details->addWidget(hint);
    opBox->addLayout(opLine);
    opBox->addWidget(m_opOff);
    opBox->addWidget(m_opDetails);
    opBox->addWidget(m_opNote);

    QVBoxLayout *vaultBox = nullptr;
    Ui::Card *vault = group(Icons::Name::Shield, tr("Passwords on This Computer"),
                            tr("For the connections whose credentials are kept here: their passwords and pre-shared "
                               "keys. The rest of what they need is in TunnelDeck's settings."),
                            &vaultBox);
    m_vaultWhere = new Ui::Text;
    m_vaultWhere->setWordWrap(true);
    m_vaultChoice = new Ui::Segmented({tr("Keyring"), tr("Passwords File")});
    m_vaultChoice->setAccessibleDescription(tr("Where the passwords are kept"));
    connect(m_vaultChoice, &Ui::Segmented::currentChanged, this, &SettingsPage::chooseSecrets);
    m_vaultChoiceRow = new QWidget;
    auto *choiceLine = new QHBoxLayout(m_vaultChoiceRow);
    choiceLine->setContentsMargins(0, 0, 0, 0);
    choiceLine->setSpacing(12);
    choiceLine->addWidget(new Ui::Text(tr("Kept in")), 1);
    choiceLine->addWidget(m_vaultChoice);
    m_vaultState = new Ui::Text;
    m_vaultState->setWordWrap(true);
    m_vaultCreate = new Ui::Button(tr("Create…"), Ui::Button::Kind::Tinted);
    m_vaultCreate->setGlyph(Icons::Name::Plus);
    connect(m_vaultCreate, &QPushButton::clicked, this, [this] { openVault(int(VaultPrompt::Mode::Create)); });
    m_vaultUnlock = new Ui::Button(tr("Unlock…"), Ui::Button::Kind::Tinted);
    m_vaultUnlock->setGlyph(Icons::Name::Key);
    connect(m_vaultUnlock, &QPushButton::clicked, this, [this] { openVault(int(VaultPrompt::Mode::Unlock)); });
    m_vaultLock = new Ui::Button(tr("Lock"));
    connect(m_vaultLock, &QPushButton::clicked, this, &SettingsPage::lockVault);
    m_vaultChange = new Ui::Button(tr("Change Master Password…"));
    connect(m_vaultChange, &QPushButton::clicked, this, [this] { openVault(int(VaultPrompt::Mode::Change)); });
    auto *vaultButtons = new QHBoxLayout;
    vaultButtons->setSpacing(8);
    vaultButtons->addWidget(m_vaultCreate);
    vaultButtons->addWidget(m_vaultUnlock);
    vaultButtons->addWidget(m_vaultLock);
    vaultButtons->addWidget(m_vaultChange);
    vaultButtons->addStretch(1);
    m_vaultHint = new Ui::Text({}, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
    m_vaultHint->setWordWrap(true);
    m_vaultNote = failure();
    vaultBox->addWidget(m_vaultChoiceRow);
    vaultBox->addWidget(m_vaultWhere);
    vaultBox->addWidget(m_vaultState);
    vaultBox->addLayout(vaultButtons);
    vaultBox->addWidget(m_vaultHint);
    vaultBox->addWidget(m_vaultNote);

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
#else
    const QString iconTitle = tr("Tray Icon");
#endif
    Ui::Card *icon = group(Icons::Name::Pointer, iconTitle, tr("What a click on TunnelDeck's icon opens."), &iconBox);
    // the icon has no menu of its own: both buttons are the app's
    const QString clickNames[] = {tr("Click"), tr("Right click")};
    for (int i = 0; i < 2; ++i) {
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

    QVBoxLayout *updateBox = nullptr;
    Ui::Card *update = group(Icons::Name::Refresh, tr("New Versions"),
                             tr("A strip in the window and in the quick panel says when a newer TunnelDeck came out, "
                                "and leads to its page. Nothing is downloaded or installed by itself."),
                             &updateBox);
    m_updateOn = new Ui::Switch;
    m_updateOn->setAccessibleName(tr("Look for a new version once a day"));
    connect(m_updateOn, &QAbstractButton::toggled, this, [](bool on) { UpdateCheck::instance()->setEnabled(on); });
    auto *updateWords = new QVBoxLayout;
    updateWords->setSpacing(1);
    updateWords->addWidget(new Ui::Text(tr("Look for a new version once a day")));
    auto *updateMore = new Ui::Text(tr("It asks GitHub for the latest release. Nothing about you or your connections "
                                       "goes with the question."),
                                    0.88, QFont::Normal, Ui::Text::Ink::Faint);
    updateMore->setWordWrap(true);
    updateWords->addWidget(updateMore);
    auto *updateLine = new QHBoxLayout;
    updateLine->setSpacing(12);
    updateLine->addLayout(updateWords, 1);
    updateLine->addWidget(m_updateOn, 0, Qt::AlignVCenter);
    m_updateState = new Ui::Text({}, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
    m_updateState->setWordWrap(true);
    m_updateNow = new Ui::Button(tr("Look Now"));
    connect(m_updateNow, &QPushButton::clicked, this, [] { UpdateCheck::instance()->checkNow(); });
    m_updatePage = new Ui::Button(tr("See What Is New"), Ui::Button::Kind::Tinted);
    connect(m_updatePage, &QPushButton::clicked, this, [] { UpdateCheck::instance()->openPage(); });
    auto *updateButtons = new QHBoxLayout;
    updateButtons->setSpacing(8);
    updateButtons->addWidget(m_updateNow);
    updateButtons->addWidget(m_updatePage);
    updateButtons->addStretch(1);
    updateBox->addLayout(updateLine);
    updateBox->addWidget(m_updateState);
    updateBox->addLayout(updateButtons);
    connect(UpdateCheck::instance(), &UpdateCheck::changed, this, &SettingsPage::fillUpdate);
    fillUpdate();

    QVBoxLayout *historyBox = nullptr;
    Ui::Card *history = group(Icons::Name::Clock, tr("History"),
                              tr("TunnelDeck's service writes down every connection: when it came up, for how long, "
                                 "and how it ended. Only an administrator of this computer can change what is "
                                 "written, and none of it leaves the computer."),
                              &historyBox);
    m_historyOn = new Ui::Switch;
    m_historyOn->setAccessibleName(tr("Write the connections down"));
    connect(m_historyOn, &QAbstractButton::toggled, this, [this](bool on) { m_store->setHistory(on, std::nullopt); });
    auto *historyOnWords = new QVBoxLayout;
    historyOnWords->setSpacing(1);
    historyOnWords->addWidget(new Ui::Text(tr("Write the connections down")));
    auto *historyOnMore = new Ui::Text(tr("Switching it off keeps what is already written."), 0.88, QFont::Normal,
                                       Ui::Text::Ink::Faint);
    historyOnMore->setWordWrap(true);
    historyOnWords->addWidget(historyOnMore);
    auto *historyOnLine = new QHBoxLayout;
    historyOnLine->setSpacing(12);
    historyOnLine->addLayout(historyOnWords, 1);
    historyOnLine->addWidget(m_historyOn, 0, Qt::AlignVCenter);
    m_historyKeep = new Ui::Segmented({tr("3 Months"), tr("6 Months"), tr("1 Year"), tr("For Ever")});
    m_historyKeep->setAccessibleDescription(tr("Keep for"));
    connect(m_historyKeep, &Ui::Segmented::currentChanged, this,
            [this](int index) { m_store->setHistory(std::nullopt, HistoryMonths[index]); });
    auto *historyKeepLine = new QHBoxLayout;
    historyKeepLine->setSpacing(12);
    historyKeepLine->addWidget(new Ui::Text(tr("Keep for")), 1);
    historyKeepLine->addWidget(m_historyKeep);
    m_historyNote = new Ui::Text({}, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
    m_historyNote->setWordWrap(true);
    m_historyNote->hide();
    m_historyErase = new Ui::Button(tr("Erase History…"));
    connect(m_historyErase, &QPushButton::clicked, this, &SettingsPage::eraseHistory);
    historyBox->addLayout(historyOnLine);
    historyBox->addLayout(historyKeepLine);
    historyBox->addWidget(m_historyNote);
    historyBox->addWidget(m_historyErase, 0, Qt::AlignLeft);
    connect(m_store, &SettingsStore::historySet, this, &SettingsPage::fillHistory);
    connect(m_store, &SettingsStore::historyCleared, this, [this](const QJsonObject &result) {
        m_historyErase->setEnabled(true);
        m_historyNote->setText(result[u"ok"_s].toBool()
                                   ? tr("The history was erased.")
                                   : tr("The history could not be erased: %1")
                                         .arg(ServiceText::translate(result[u"error"_s].toString())));
        m_historyNote->show();
    });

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

    QVBoxLayout *licenseBox = nullptr;
    m_licenseCard = group(Icons::Name::Document, tr("License"),
                          tr("Official builds of TunnelDeck open new connections during a 60-day evaluation, then with "
                             "a license. A license never takes a connection down."),
                          &licenseBox);
    m_licenseState = new Ui::Text;
    m_licenseState->setWordWrap(true);
    m_licenseWho = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Secondary);
    m_licenseWho->setWordWrap(true);
    m_licenseWho->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_licenseMore = new Ui::Text({}, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
    m_licenseMore->setWordWrap(true);
    m_licenseProblem = new Ui::Text({}, 0.92);
    m_licenseProblem->setTone(Tone::Warning);
    m_licenseProblem->setWordWrap(true);
    m_licenseField = new Ui::Field(u"TD1-…"_s);
    m_licenseField->setMono(true);
    m_licenseField->edit()->setAccessibleName(tr("License key"));
    m_licenseAdd = new Ui::Button(tr("Add"), Ui::Button::Kind::Tinted);
    m_licenseAdd->setGlyph(Icons::Name::Plus);
    connect(m_licenseAdd, &QPushButton::clicked, this, [this] { addLicense(m_licenseField->text()); });
    connect(m_licenseField->edit(), &QLineEdit::returnPressed, this, [this] { addLicense(m_licenseField->text()); });
    auto *openLicense = new Ui::Button(tr("Open File…"));
    openLicense->setGlyph(Icons::Name::Folder);
    connect(openLicense, &QPushButton::clicked, this, &SettingsPage::openLicenseFile);
    m_licenseEntry = new QWidget;
    auto *entry = new QHBoxLayout(m_licenseEntry);
    entry->setContentsMargins(0, 0, 0, 0);
    entry->setSpacing(8);
    entry->addWidget(m_licenseField, 1);
    entry->addWidget(m_licenseAdd);
    entry->addWidget(openLicense);
    m_licenseNote = failure();
    m_licenseBuy = new Ui::Button(tr("Buy a License…"), Ui::Button::Kind::Link);
    m_licenseBuy->setTone(std::nullopt);
    connect(m_licenseBuy, &QPushButton::clicked, this, [this] { QDesktopServices::openUrl(QUrl(m_license.buyUrl)); });
    m_licenseRemove = new Ui::Button(tr("Remove License…"));
    connect(m_licenseRemove, &QPushButton::clicked, this, &SettingsPage::removeLicense);
    auto *licenseButtons = new QHBoxLayout;
    licenseButtons->setSpacing(8);
    licenseButtons->addWidget(m_licenseBuy);
    licenseButtons->addStretch(1);
    licenseButtons->addWidget(m_licenseRemove);
    licenseBox->addWidget(m_licenseState);
    licenseBox->addWidget(m_licenseWho);
    licenseBox->addWidget(m_licenseMore);
    licenseBox->addWidget(m_licenseProblem);
    licenseBox->addWidget(m_licenseEntry);
    licenseBox->addWidget(m_licenseNote);
    licenseBox->addLayout(licenseButtons);
    m_licenseCard->hide();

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
    layout->addWidget(vault);
    layout->addWidget(icon);
    layout->addWidget(m_loginCard);
    layout->addWidget(notices);
    layout->addWidget(update);
    layout->addWidget(history);
    layout->addWidget(card);
    layout->addWidget(m_licenseCard);
    layout->addStretch(1);

    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    m_scroll = scrolling(inside);
    outer->addWidget(m_scroll);
}

// ---- the history

void SettingsPage::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    // how it stands is the service's to say
    m_store->setHistory(std::nullopt, std::nullopt);
}

void SettingsPage::fillHistory(const QJsonObject &result)
{
    const bool ok = result[u"ok"_s].toBool();
    for (QWidget *w : {static_cast<QWidget *>(m_historyOn), static_cast<QWidget *>(m_historyKeep),
                       static_cast<QWidget *>(m_historyErase)})
        w->setEnabled(ok);
    if (!ok) {
        m_historyNote->setText(tr("The service could not be asked: %1")
                                   .arg(ServiceText::translate(result[u"error"_s].toString())));
        m_historyNote->show();
        return;
    }
    m_historyOn->setCheckedQuietly(result[u"enabled"_s].toBool());
    const int months = result[u"keep_months"_s].toInt();
    // the nearest choice that keeps no less
    int index = 3;
    for (int i = 0; i < 3 && months != 0; ++i) {
        if (months <= HistoryMonths[i]) {
            index = i;
            break;
        }
    }
    const bool exact = HistoryMonths[index] == months;
    m_historyKeep->blockSignals(true);
    m_historyKeep->setCurrent(index);
    m_historyKeep->blockSignals(false);
    m_historyNote->setText(exact ? QString() : tr("Kept for %n month(s), as set from the command line.", nullptr, months));
    m_historyNote->setVisible(!exact);
}

void SettingsPage::eraseHistory()
{
    QMessageBox box(QMessageBox::Warning, window()->windowTitle(), tr("Erase the history of the connections?"),
                    QMessageBox::Cancel, this);
    box.setTextFormat(Qt::PlainText);
    box.setInformativeText(tr("Every connection written down so far is erased, and cannot be brought back. Those "
                              "still up stay in it."));
    QPushButton *erase = box.addButton(tr("Erase"), QMessageBox::DestructiveRole);
    box.setDefaultButton(QMessageBox::Cancel);
    // a sheet on the window
    box.setWindowModality(Qt::WindowModal);
    box.exec();
    if (box.clickedButton() != erase)
        return;
    m_historyErase->setEnabled(false);
    m_store->clearHistory();
}

QString SettingsPage::historyNote() const
{
    return m_historyNote->isHidden() ? QString() : m_historyNote->text();
}

// ---- the license

void SettingsPage::setLicense(const LicenseInfo &license)
{
    m_license = license;
    fillLicense();
}

void SettingsPage::showLicense()
{
    if (m_licenseCard->isVisible())
        m_scroll->ensureWidgetVisible(m_licenseCard, 0, 24);
}

QWidget *SettingsPage::licenseCard() const
{
    return m_licenseCard;
}

QString SettingsPage::licenseText() const
{
    QStringList lines;
    for (const Ui::Text *t : {m_licenseState, m_licenseWho, m_licenseMore, m_licenseProblem}) {
        if (!t->isHidden() && !t->text().isEmpty())
            lines.append(t->text());
    }
    return lines.join(u'\n');
}

QString SettingsPage::licenseRefusal() const
{
    return m_licenseNote->isHidden() ? QString() : m_licenseNote->text();
}

void SettingsPage::fillLicense()
{
    const LicenseInfo &l = m_license;
    m_licenseCard->setVisible(l.state != LicenseInfo::State::Unknown);
    const bool selfBuilt = l.state == LicenseInfo::State::SelfBuilt;
    m_licenseState->setTextIfChanged(Describe::license(l));
    m_licenseState->setTone(Describe::tone(l));
    m_licenseWho->setTextIfChanged(Describe::licensee(l));
    m_licenseWho->setVisible(l.has);

    QString more;
    if (selfBuilt) {
        more = tr("That is free for a person who uses it for themselves, also for their work, and for an organization "
                  "that pays a seat for everyone who uses it on its behalf.");
    } else if (l.has && !l.covers) {
        more = tr("The license covers the versions that came out until %1.").arg(Describe::day(l.updatesUntil));
    } else if (l.has && l.updatesEnded) {
        more = tr("Updates ended on %1: this version stays licensed for good, and newer ones need a renewal.")
                   .arg(Describe::day(l.updatesUntil));
    } else if (l.has) {
        more = tr("New versions are included until %1; each one that comes out by then stays licensed for good.")
                   .arg(Describe::day(l.updatesUntil));
    }
    if (l.has && l.system)
        more += u' ' + tr("Installed for everyone on this computer, by your organization.");
    m_licenseMore->setTextIfChanged(more.trimmed());
    m_licenseMore->setVisible(!more.isEmpty());
    m_licenseProblem->setTextIfChanged(l.problem.isEmpty() ? QString()
                                                           : tr("A license file could not be used: %1").arg(l.problem));
    m_licenseProblem->setVisible(!l.problem.isEmpty());

    m_licenseEntry->setVisible(!selfBuilt);
    m_licenseBuy->setVisible(!selfBuilt && !l.buyUrl.isEmpty()
                             && !(l.state == LicenseInfo::State::Licensed && !l.updatesEnded));
    m_licenseBuy->setText(l.has ? tr("Renew the License…") : tr("Buy a License…"));
    // one the organization installed is theirs to remove
    m_licenseRemove->setVisible(!selfBuilt && l.has && !l.system);
    if (selfBuilt)
        m_licenseNote->hide();
}

void SettingsPage::addLicense(const QString &text)
{
    if (text.trimmed().isEmpty())
        return;
    const QJsonObject out = m_store->installLicense(text);
    if (!out[u"ok"_s].toBool()) {
        m_licenseField->setProblem(true);
        m_licenseNote->setText(
            tr("The license was not added: %1").arg(ServiceText::translate(out[u"error"_s].toString())));
        m_licenseNote->show();
        return;
    }
    m_licenseField->setProblem(false);
    m_licenseField->setText({});
    m_licenseNote->hide();
    setLicense(LicenseInfo::fromJson(out));
}

void SettingsPage::openLicenseFile()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Open a License"), QDir::homePath());
    if (path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        m_licenseNote->setText(tr("Could not read %1: %2").arg(QFileInfo(path).fileName(), file.errorString()));
        m_licenseNote->show();
        return;
    }
    addLicense(QString::fromUtf8(file.read(64 * 1024)));
}

void SettingsPage::removeLicense()
{
    QMessageBox box(QMessageBox::Warning, window()->windowTitle(), tr("Remove the license from this computer?"),
                    QMessageBox::Cancel, this);
    box.setInformativeText(tr("Without it, TunnelDeck opens new connections only while it is in its evaluation. Keep "
                              "the license's e-mail to add it again."));
    QPushButton *remove = box.addButton(tr("Remove"), QMessageBox::DestructiveRole);
    box.setDefaultButton(QMessageBox::Cancel);
    // a sheet on the window
    box.setWindowModality(Qt::WindowModal);
    box.exec();
    if (box.clickedButton() != remove)
        return;
    const QJsonObject out = m_store->removeLicense();
    if (!out[u"ok"_s].toBool()) {
        m_licenseNote->setText(
            tr("The license was not removed: %1").arg(ServiceText::translate(out[u"error"_s].toString())));
        m_licenseNote->show();
        return;
    }
    m_licenseNote->hide();
    setLicense(LicenseInfo::fromJson(out));
}

void SettingsPage::setData(const QJsonObject &editable)
{
    m_data = editable;
    m_settings = editable[u"settings"_s].toObject();
    fillHosts();
    fillOp();
    fillSecrets();
    for (int i = 0; i < m_notify.size(); ++i)
        m_notify[i]->setCheckedQuietly(Preferences::notifies(Kinds[i]));
    for (int i = 0; i < m_clicks.size(); ++i)
        m_clicks[i]->setCurrent(Preferences::onClick(i == 1) == Preferences::Click::Panel ? 1 : 0);
    fillLogin();
}

void SettingsPage::fillUpdate()
{
    const UpdateCheck *check = UpdateCheck::instance();
    m_updateOn->setCheckedQuietly(check->enabled());
    const QString mine = check->current();
    const QString latest = check->latest();
    // skipped or not: this is where to find it again
    const bool newer = check->isNewer();
    QString text;
    if (check->isChecking()) {
        text = tr("Looking…");
    } else if (!check->problem().isEmpty()) {
        text = tr("Could not look: %1").arg(check->problem());
    } else if (newer) {
        text = tr("TunnelDeck %1 is available. This is TunnelDeck %2.").arg(latest, mine);
    } else if (check->lastChecked().isValid()) {
        text = tr("This is TunnelDeck %1, the latest version. Last looked on %2.")
                   .arg(mine, QLocale().toString(check->lastChecked().toLocalTime(), QLocale::ShortFormat));
    } else {
        text = tr("This is TunnelDeck %1.").arg(mine);
    }
    m_updateState->setTextIfChanged(text);
    m_updateNow->setEnabled(!check->isChecking());
    m_updatePage->setVisible(newer && !check->isChecking());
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

QString SettingsPage::onePasswordWarning() const
{
    return m_opOff->isVisible() ? m_opOff->text() : QString();
}

QString SettingsPage::secretsText() const
{
    QStringList out;
    for (const Ui::Text *t : {m_vaultWhere, m_vaultState, m_vaultNote}) {
        if (t->isVisibleTo(this) && !t->text().isEmpty())
            out.append(t->text());
    }
    return out.join(u'\n');
}

void SettingsPage::setOnePassword(bool on)
{
    QJsonObject settings = m_settings;
    settings[u"onepassword"_s] = on;
    if (!saveSettings(settings, m_opNote)) {
        m_opSwitch->setCheckedQuietly(!on);
        return;
    }
    // until the settings are read again
    m_data[u"onepassword_on"_s] = on;
    fillOp();
}

void SettingsPage::fillOp()
{
    const bool on = m_data[u"onepassword_on"_s].toBool();
    m_opSwitch->setCheckedQuietly(on);
    m_opDetails->setVisible(on);
    int using1P = 0;
    for (const QJsonValue &p : m_data[u"profiles"_s].toArray()) {
        if (p[u"credential"_s][u"source"_s].toString() == u"1password")
            ++using1P;
    }
    m_opOff->setText(tr("%n connection(s) read their credentials from 1Password, and do not connect while this is "
                        "off.",
                        nullptr, using1P));
    m_opOff->setVisible(!on && using1P > 0);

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

void SettingsPage::fillSecrets()
{
    const QJsonObject secrets = m_data[u"secrets"_s].toObject();
    const QString kind = secrets[u"kind"_s].toString();
    int stored = 0;
    const QJsonObject byProfile = secrets[u"stored"_s].toObject();
    for (auto it = byProfile.begin(); it != byProfile.end(); ++it)
        stored += int(it.value().toArray().size());

    const bool onLinux = kind == u"keyring" || kind == u"file";
    m_vaultChoiceRow->setVisible(onLinux);
    m_vaultChoice->blockSignals(true);
    m_vaultChoice->setCurrent(kind == u"file" ? 1 : 0);
    m_vaultChoice->blockSignals(false);
    for (Ui::Button *b : {m_vaultCreate, m_vaultUnlock, m_vaultLock, m_vaultChange})
        b->hide();
    m_vaultState->hide();
    m_vaultState->setInk(Ui::Text::Ink::Secondary);

    // "0 senha guardada" would be Portuguese's plural rule, but no one says it
    const QString count = stored == 0 ? tr("None kept yet.") : tr("%n password(s) kept.", nullptr, stored);
    if (kind == u"keychain") {
        m_vaultWhere->setText(tr("In the macOS keychain, as TunnelDeck's. %1").arg(count));
        m_vaultHint->setText(tr("After an update of TunnelDeck, macOS may ask once whether it may read them: choose "
                                "Always Allow."));
    } else if (kind == u"keyring") {
        m_vaultWhere->setText(tr("In the keyring of your session, GNOME Keyring or KWallet, which asks for its own "
                                 "password when it is locked. %1")
                                  .arg(count));
        m_vaultHint->setText(tr("Changing where they are does not move the passwords already kept: type them again "
                                "in each connection."));
    } else {
        m_vaultWhere->setText(tr("In a file of TunnelDeck's own, encrypted with a master password, which is asked "
                                 "once each time TunnelDeck opens. %1")
                                  .arg(count));
        m_vaultHint->setText(tr("Changing where they are does not move the passwords already kept: type them again "
                                "in each connection."));
        const QString file = secrets[u"file"_s].toString();
        m_vaultState->show();
        if (file == u"missing") {
            m_vaultState->setText(tr("Not created yet: it is made with its master password."));
            m_vaultCreate->show();
        } else if (file == u"locked") {
            m_vaultState->setTone(Tone::Warning);
            m_vaultState->setText(tr("Locked: connections kept here wait for its master password."));
            m_vaultUnlock->show();
        } else {
            m_vaultState->setTone(Tone::Up);
            m_vaultState->setText(tr("Open until TunnelDeck quits."));
            m_vaultLock->show();
            m_vaultChange->show();
        }
    }
    const QString error = secrets[u"error"_s].toString();
    m_vaultNote->setText(error.isEmpty() ? QString()
                                         : tr("They could not be listed: %1").arg(ServiceText::translate(error)));
    m_vaultNote->setVisible(!error.isEmpty());
}

void SettingsPage::chooseSecrets(int index)
{
    QJsonObject settings = m_settings;
    if (index == 1)
        settings[u"secrets"_s] = u"file"_s;
    else
        // the keyring is what holds when nothing is said
        settings.remove(u"secrets"_s);
    if (!saveSettings(settings, m_vaultNote))
        fillSecrets();
    // the store's state comes with the settings read again
}

void SettingsPage::openVault(int mode)
{
    VaultPrompt::ask(m_store, VaultPrompt::Mode(mode), window());
}

void SettingsPage::lockVault()
{
    m_store->vault(-1, SettingsStore::VaultAction::Lock, {});
}
