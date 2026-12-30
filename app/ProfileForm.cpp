#include "ProfileForm.h"

#include "KeepUpEditor.h"

#include "ServiceText.h"
#include "SettingsStore.h"
#include "VaultPrompt.h"
#include "ui/Widgets.h"

#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QGridLayout>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QRegularExpression>
#include <QScrollArea>
#include <QVBoxLayout>

using namespace std::chrono_literals;
using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

const QStringList Stacks{u"openvpn"_s, u"forti"_s, u"ipsec"_s, u"cisco"_s, u"sonicwall"_s};

// the names the makers give them
QString kindLabel(const QString &stack)
{
    if (stack == u"openvpn")
        return u"OpenVPN"_s;
    if (stack == u"forti")
        return u"FortiGate SSL"_s;
    if (stack == u"ipsec")
        return u"IPsec"_s;
    if (stack == u"cisco")
        return u"Cisco Secure Access"_s;
    if (stack == u"sonicwall")
        return u"SonicWall SSL VPN"_s;
    return stack;
}

const QStringList Secrets{u"password"_s, u"psk"_s};

// what a field kept here is called on the form
QString localLabel(const QString &field)
{
    if (field == u"host")
        return ProfileForm::tr("Gateway");
    if (field == u"port")
        return ProfileForm::tr("Port");
    if (field == u"username")
        return ProfileForm::tr("User name");
    if (field == u"password")
        return ProfileForm::tr("Password");
    if (field == u"realm")
        return ProfileForm::tr("Realm");
    if (field == u"domain")
        return ProfileForm::tr("Domain");
    if (field == u"trusted_cert")
        return ProfileForm::tr("Certificates");
    if (field == u"host_backup")
        return ProfileForm::tr("Second gateway");
    if (field == u"psk")
        return ProfileForm::tr("Pre-shared key");
    if (field == u"local_id")
        return ProfileForm::tr("Identity");
    if (field == u"subnet")
        return ProfileForm::tr("Remote networks");
    if (field == u"routes")
        return ProfileForm::tr("Routes");
    if (field == u"routes_exclude")
        return ProfileForm::tr("Kept local");
    if (field == u"dns_servers")
        return ProfileForm::tr("DNS servers");
    if (field == u"dns_domain")
        return ProfileForm::tr("DNS domains");
    return field;
}

// an example where one says more than "needed"
QString localExample(const QString &field, const QString &stack)
{
    if (field == u"port" && stack == u"sonicwall")
        return u"4433"_s;
    if (field == u"domain")
        return u"LocalDomain"_s;
    if (field == u"host")
        return u"vpn.example.com"_s;
    if (field == u"host_backup")
        return u"vpn2.example.com"_s;
    if (field == u"port")
        return u"443"_s;
    if (field == u"subnet" || field == u"routes")
        return u"10.1.0.0/16, 10.2.0.0/16"_s;
    if (field == u"routes_exclude")
        return u"10.1.9.0/24"_s;
    if (field == u"dns_servers")
        return u"10.1.0.53"_s;
    if (field == u"dns_domain")
        return u"corp.example"_s;
    return {};
}

// What a refusal of a field kept here means; empty: say what the library said
QString localProblem(const QString &field)
{
    if (field == u"host" || field == u"host_backup")
        return ProfileForm::tr("A host name or an IPv4 address.");
    if (field == u"port")
        return ProfileForm::tr("A port number, from 1 to 65535.");
    if (field == u"trusted_cert")
        return ProfileForm::tr("SHA-256 digests, 64 hexadecimal digits each, separated by spaces or commas.");
    if (field == u"subnet" || field == u"routes" || field == u"routes_exclude")
        return ProfileForm::tr("Networks such as 10.1.0.0/16, separated by spaces or commas.");
    if (field == u"dns_servers")
        return ProfileForm::tr("IPv4 addresses, separated by spaces or commas.");
    if (field == u"dns_domain")
        return ProfileForm::tr("Domain names, separated by spaces or commas.");
    return {};
}

bool isMono(const QString &field)
{
    static const QStringList words{u"username"_s, u"realm"_s, u"domain"_s, u"local_id"_s, u"password"_s, u"psk"_s};
    return !words.contains(field);
}

QString fieldHint(const QString &field, const QString &stack)
{
    if (field == u"ovpn_file")
        return ProfileForm::tr("The .ovpn file, as a full path (~/ is your home folder)");
    if ((field == u"username" || field == u"password") && stack == u"cisco")
        return field == u"username" ? ProfileForm::tr("The account, to fill in the sign-in page")
                                    : ProfileForm::tr("The password, to fill in the sign-in page");
    if (field == u"username")
        return ProfileForm::tr("The user name");
    if (field == u"password")
        return stack == u"openvpn" ? ProfileForm::tr("The password, when the server asks for one")
                                   : ProfileForm::tr("The password");
    if (field == u"host")
        return ProfileForm::tr("The gateway's name or address");
    if (field == u"port")
        return stack == u"sonicwall" ? ProfileForm::tr("The gateway's port; 4433 when empty")
                                     : ProfileForm::tr("The gateway's port; 443 when empty");
    if (field == u"domain")
        return ProfileForm::tr("The domain to sign in to, as the gateway's sign-in page names it");
    if (field == u"realm")
        return ProfileForm::tr("The realm, when the gateway has one");
    if (field == u"trusted_cert")
        return ProfileForm::tr("SHA-256 digests of gateway certificates to accept");
    if (field == u"host_backup")
        return ProfileForm::tr("A second gateway, tried when the first does not answer");
    if (field == u"psk")
        return ProfileForm::tr("The pre-shared key");
    if (field == u"local_id")
        return ProfileForm::tr("The identity of the first round, when it is not the user name");
    if (field == u"subnet")
        return ProfileForm::tr("The networks behind the gateway, as it was told");
    if (field == u"routes")
        return ProfileForm::tr("The networks that go through the tunnel; none: only see what the gateway offers");
    if (field == u"routes_exclude")
        return ProfileForm::tr("Networks among those that stay on the local network");
    if (field == u"dns_servers")
        return ProfileForm::tr("The DNS servers for the domains; none: the gateway's");
    if (field == u"dns_domain")
        return ProfileForm::tr("The domains those servers answer for");
    return {};
}

// What a refusal of the library means, said for the field it names.
QString problemFor(const QString &field)
{
    if (field == u"name")
        return ProfileForm::tr("Give the connection a name.");
    if (field == u"vault")
        return ProfileForm::tr("The vault's name, as 1Password shows it. It cannot start with a dash.");
    if (field == u"item")
        return ProfileForm::tr("The item's name, as 1Password shows it. It cannot start with a dash.");
    if (field == u"account")
        return ProfileForm::tr("The account cannot start with a dash.");
    if (field == u"ike" || field == u"esp")
        return ProfileForm::tr("Proposals as strongSwan writes them, separated by commas, such as aes256-sha256-modp2048.");
    if (field == u"server")
        return ProfileForm::tr("Only the gateway's name or address: no https:// and no path.");
    if (field == u"usergroup")
        return ProfileForm::tr("Only letters, digits, dashes, underscores and dots.");
    if (field == u"idp_hosts")
        return ProfileForm::tr("Host names, separated by spaces or commas.");
    if (field == u"web_user_agent")
        return ProfileForm::tr("Plain ASCII letters and signs only, up to 512 of them.");
    if (field == u"ovpn_file")
        return ProfileForm::tr("A full path, starting with / or ~/.");
    if (field == u"aliases")
        return ProfileForm::tr("A field's name cannot have a line break or a double quote.");
    if (field == u"keep_up")
        return ProfileForm::tr("Keep Connected needs at least one day.");
    return {};
}

QStringList words(const QString &text)
{
    static const QRegularExpression separators(u"[\\s,]+"_s);
    return text.split(separators, Qt::SkipEmptyParts);
}

// An icon that follows the theme.
class Mark : public QLabel
{
public:
    Mark()
    {
        setFixedSize(16, 16);
        set({});
    }

    void set(const QString &state)
    {
        m_state = state;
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
        const qreal scale = devicePixelRatioF() > 1 ? devicePixelRatioF() : 2.0;
        if (m_state == u"found")
            setPixmap(Icons::pixmap(Icons::Name::Check, Theme::ink(Tone::Up, dark), 16, scale));
        else if (m_state == u"missing")
            setPixmap(Icons::pixmap(Icons::Name::Warning, Theme::ink(Tone::Failed, dark), 16, scale));
        else if (m_state == u"optional")
            setPixmap(Icons::pixmap(Icons::Name::Dash, Theme::surfaces(dark).text3, 16, scale));
        else
            // not looked at yet
            setPixmap(Icons::pixmap(Icons::Name::Ring, Theme::surfaces(dark).text3, 16, scale));
    }

    QString m_state;
};

} // namespace

ProfileForm::ProfileForm(SettingsStore *store, QWidget *parent)
    : QWidget(parent)
    , m_store(store)
{
    // ---- the form, made again for each profile
    m_scroll = new QScrollArea;
    m_scroll->setWidgetResizable(true);
    m_scroll->setFrameShape(QFrame::NoFrame);
    m_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_scroll->viewport()->setAutoFillBackground(false);

    m_status = new Ui::Text({}, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
    m_status->setWordWrap(true);
    m_remove = new Ui::Button(tr("Remove…"), Ui::Button::Kind::Link);
    m_remove->setTone(Tone::Failed);
    m_remove->hide();
    connect(m_remove, &QPushButton::clicked, this, &ProfileForm::removeCurrent);
    m_discard = new Ui::Button(tr("Discard Changes"));
    connect(m_discard, &QPushButton::clicked, this, &ProfileForm::discard);
    m_save = new Ui::Button(tr("Save"), Ui::Button::Kind::Primary);
    m_save->setDefault(true);
    connect(m_save, &QPushButton::clicked, this, &ProfileForm::save);
    auto *foot = new QHBoxLayout;
    foot->setContentsMargins(0, 10, 0, 0);
    foot->setSpacing(8);
    foot->addWidget(m_remove);
    foot->addWidget(m_status, 1);
    foot->addWidget(m_discard);
    foot->addWidget(m_save);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    layout->addWidget(m_scroll, 1);
    layout->addLayout(foot);

    m_fade.setSingleShot(true);
    m_fade.setInterval(4s);
    connect(&m_fade, &QTimer::timeout, this, [this] { setStatus({}); });
    connect(m_store, &SettingsStore::checked, this, &ProfileForm::checked);
    connect(m_store, &SettingsStore::ovpnStored, this, &ProfileForm::ovpnStored);
    connect(m_store, &SettingsStore::secretsSaved, this, &ProfileForm::secretsSaved);
    edited();
}

void ProfileForm::setData(const QJsonObject &editable)
{
    m_data = editable;
    m_profiles = editable[u"profiles"_s].toArray();
    // what is being typed stays
    if (m_drafting || isDirty() || m_replacing.isEmpty())
        return;
    showProfile(m_replacing);
}

void ProfileForm::setBusy(const QSet<QString> &ids)
{
    if (ids == m_busy)
        return;
    m_busy = ids;
    updateHeader();
}

void ProfileForm::setHeadless(bool headless)
{
    m_headless = headless;
}

QStringList ProfileForm::names() const
{
    QStringList out;
    for (const QJsonValue &v : m_profiles)
        out.append(v[u"name"_s].toString());
    return out;
}

bool ProfileForm::showProfile(const QString &id)
{
    for (const QJsonValue &v : std::as_const(m_profiles)) {
        if (v[u"id"_s].toString() == id) {
            build(v.toObject(), false);
            return true;
        }
    }
    clearForm();
    return false;
}

void ProfileForm::startNew(const QString &stack)
{
    // what was typed so far stays when the kind changes
    QJsonObject p{{u"id"_s, u""_s}, {u"stack"_s, stack}};
    const QJsonObject before = m_drafting ? draft() : QJsonObject();
    p[u"name"_s] = before[u"name"_s].toString();
    // 1Password when it is used; this computer otherwise
    p[u"credential"_s] = before.contains(u"credential"_s) ? before[u"credential"_s]
        : m_data[u"onepassword_on"_s].toBool()
        ? QJsonValue(QJsonObject{{u"source"_s, u"1password"_s}, {u"vault"_s, u""_s}, {u"item"_s, u""_s}})
        : QJsonValue(QJsonObject{{u"source"_s, u"local"_s}});
    if (stack == u"ipsec") {
        p[u"ike"_s] = u""_s;
        p[u"esp"_s] = u""_s;
    } else if (stack == u"cisco") {
        p[u"server"_s] = u""_s;
        p[u"usergroup"_s] = u""_s;
    }
    build(p, true);
    if (QWidget *name = m_fields.value(u"name"_s))
        name->setFocus();
}

void ProfileForm::clearForm()
{
    // a look at the item, or the keychain, may still answer
    ++m_token;
    ++m_secretsToken;
    m_savingSecrets = false;
    m_adding = false;
    m_original = {};
    m_baseline = {};
    m_replacing.clear();
    m_drafting = false;
    m_kept.clear();
    m_stored.clear();
    m_forget.clear();
    m_forgetButtons.clear();
    m_sourceChoice = nullptr;
    m_ikeVersion = nullptr;
    m_fields.clear();
    m_notes.clear();
    m_markLabels.clear();
    m_marks.clear();
    m_avatar = nullptr;
    m_title = nullptr;
    m_subtitle = nullptr;
    m_stackChoice = nullptr;
    m_primary = nullptr;
    m_follow = nullptr;
    m_browserAgent = nullptr;
    m_check = nullptr;
    m_checkBar = nullptr;
    m_checkText = nullptr;
    m_configText = nullptr;
    m_formerFile.clear();
    m_storeButton = nullptr;
    m_storeBar = nullptr;
    m_labels = nullptr;
    if (QWidget *old = m_scroll->takeWidget())
        old->deleteLater();
    m_form = nullptr;
    m_formLayout = nullptr;
    setStatus({});
    updateHeader();
    edited();
}

void ProfileForm::build(const QJsonObject &profile, bool drafting)
{
    m_original = profile;
    m_drafting = drafting;
    m_replacing = drafting ? QString() : profile[u"id"_s].toString();
    m_stack = profile[u"stack"_s].toString();
    // a look at another profile's item, or its secrets, may still answer
    ++m_token;
    ++m_secretsToken;
    m_savingSecrets = false;
    m_fields.clear();
    m_notes.clear();
    m_markLabels.clear();
    m_marks.clear();
    m_stackChoice = nullptr;
    m_sourceChoice = nullptr;
    m_ikeVersion = nullptr;
    m_browserAgent = nullptr;
    m_keepUp = nullptr;
    m_check = nullptr;
    m_checkBar = nullptr;
    m_checkText = nullptr;
    m_configText = nullptr;
    m_formerFile.clear();
    m_storeButton = nullptr;
    m_storeBar = nullptr;
    m_labels = nullptr;
    m_forget.clear();
    m_forgetButtons.clear();
    const QJsonObject cred = profile[u"credential"_s].toObject();
    m_local = cred[u"source"_s].toString() == u"local";
    if (!m_switching) {
        m_kept.clear();
        m_adding = false;
    }
    m_stored.clear();
    if (!m_replacing.isEmpty()) {
        const QJsonArray kept = m_data[u"secrets"_s][u"stored"_s][m_replacing].toArray();
        for (const QJsonValue &v : kept)
            m_stored.insert(v.toString());
    }

    // a new widget each time, the old one going with what it held: later,
    // as this may run from one of its own signals
    if (QWidget *old = m_scroll->takeWidget())
        old->deleteLater();
    auto *form = new QWidget;
    form->setAutoFillBackground(false);
    m_formLayout = new QVBoxLayout(form);
    // room for the scroll bar
    m_formLayout->setContentsMargins(0, m_headless ? 0 : 6, 10, 12);
    m_formLayout->setSpacing(8);
    m_scroll->setWidget(form);
    // setWidget() had it filled
    form->setAutoFillBackground(false);
    m_form = form;

    // ---- who
    m_subtitle = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Secondary);
    m_subtitle->setWordWrap(true);
    if (m_headless) {
        // only the note that it is connected
        m_formLayout->addWidget(m_subtitle);
    } else {
        m_avatar = new Ui::Avatar(52);
        m_title = new Ui::Text({}, 1.5, QFont::Bold);
        auto *words = new QVBoxLayout;
        words->setSpacing(2);
        words->addStretch(1);
        words->addWidget(m_title);
        words->addWidget(m_subtitle);
        words->addStretch(1);
        auto *head = new QHBoxLayout;
        head->setSpacing(14);
        head->addWidget(m_avatar);
        head->addLayout(words, 1);
        m_formLayout->addLayout(head);
        m_formLayout->addSpacing(6);
    }

    if (drafting) {
        QStringList labels;
        for (const QString &s : Stacks)
            labels.append(kindLabel(s));
        m_stackChoice = new Ui::Segmented(labels);
        m_stackChoice->setCurrent(int(Stacks.indexOf(m_stack)));
        connect(m_stackChoice, &Ui::Segmented::currentChanged, this, [this](int i) {
            QMetaObject::invokeMethod(this, [this, i] { startNew(Stacks.value(i)); }, Qt::QueuedConnection);
        });
        auto *kindRow = new QHBoxLayout;
        kindRow->addWidget(new Ui::Text(tr("Kind"), 1.0, QFont::DemiBold));
        kindRow->addSpacing(10);
        kindRow->addWidget(m_stackChoice);
        kindRow->addStretch(1);
        m_formLayout->addLayout(kindRow);
        m_formLayout->addSpacing(4);
    }

    // ---- the profile itself
    QGridLayout *general = addSection(tr("General"));
    addField(general, u"name"_s, tr("Name"), tr("Acme"));
    m_primary = new Ui::Switch;
    m_primary->setCheckedQuietly(profile[u"primary"_s].toBool());
    m_primary->setAccessibleName(tr("Primary"));
    connect(m_primary, &QAbstractButton::toggled, this, &ProfileForm::edited);
    auto *primaryHint = new Ui::Text(tr("The one that stays up all day: it comes first everywhere. Only one can be."),
                                     0.9, QFont::Normal, Ui::Text::Ink::Faint);
    primaryHint->setWordWrap(true);
    auto *primaryRow = new QHBoxLayout;
    primaryRow->setSpacing(10);
    primaryRow->addWidget(m_primary, 0, Qt::AlignTop);
    primaryRow->addWidget(primaryHint, 1);
    const int primaryAt = general->rowCount();
    auto *primaryLabel = new Ui::Text(tr("Primary"), 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    general->addWidget(primaryLabel, primaryAt, 0, Qt::AlignRight | Qt::AlignTop);
    general->addLayout(primaryRow, primaryAt, 1);
    m_follow = new Ui::Switch;
    m_follow->setCheckedQuietly(profile[u"routing"_s].toString() == u"automatic");
    m_follow->setAccessibleName(tr("Networks from the server"));
    connect(m_follow, &QAbstractButton::toggled, this, &ProfileForm::edited);
    auto *followHint = new Ui::Text(tr("What goes through the tunnel is what the server offers: its networks, and "
                                       "its DNS for its domains. A list of routes is then not read."),
                                    0.9, QFont::Normal, Ui::Text::Ink::Faint);
    followHint->setWordWrap(true);
    auto *followRow = new QHBoxLayout;
    followRow->setSpacing(10);
    followRow->addWidget(m_follow, 0, Qt::AlignTop);
    followRow->addWidget(followHint, 1);
    const int followAt = general->rowCount();
    auto *followLabel = new Ui::Text(tr("Automatic"), 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    general->addWidget(followLabel, followAt, 0, Qt::AlignRight | Qt::AlignTop);
    general->addLayout(followRow, followAt, 1);

    // ---- where the credentials are
    const bool opOn = m_data[u"onepassword_on"_s].toBool();
    if (opOn || !m_local) {
        m_formLayout->addSpacing(8);
        m_sourceChoice = new Ui::Segmented({u"1Password"_s, tr("This Computer")});
        m_sourceChoice->setAccessibleDescription(tr("Where the credentials are"));
        m_sourceChoice->setCurrent(m_local ? 1 : 0);
        connect(m_sourceChoice, &Ui::Segmented::currentChanged, this, [this](int i) {
            QMetaObject::invokeMethod(this, [this, i] { setSource(i == 1); }, Qt::QueuedConnection);
        });
        auto *sourceRow = new QHBoxLayout;
        sourceRow->addWidget(new Ui::Text(tr("Credentials"), 1.0, QFont::DemiBold));
        sourceRow->addSpacing(10);
        sourceRow->addWidget(m_sourceChoice);
        sourceRow->addStretch(1);
        m_formLayout->addLayout(sourceRow);
        if (!opOn) {
            auto *off = new Ui::Text(tr("1Password is turned off in Settings: this connection does not connect until "
                                        "it is turned on again, or its credentials are kept on this computer."),
                                     0.92);
            off->setTone(Tone::Warning);
            off->setWordWrap(true);
            m_formLayout->addWidget(off);
        }
    }
    if (m_local) {
        addLocalFields(m_data[u"fields"_s].toObject()[m_stack].toArray());
    } else {
        QGridLayout *op = addSection(u"1Password"_s, tr("Everything a connection needs is read from this item, at "
                                                        "once, each time it connects."));
        addField(op, u"vault"_s, tr("Vault"), tr("Work"));
        addField(op, u"item"_s, tr("Item"), tr("VPN Acme"));
        addField(op, u"account"_s, tr("Account"), tr("The usual one"),
                 tr("Only when 1Password has more than one account: its sign-in address or ID."));
        m_check = new Ui::Button(tr("Read the Item"), Ui::Button::Kind::Tinted);
        m_check->setGlyph(Icons::Name::Key);
        connect(m_check, &QPushButton::clicked, this, &ProfileForm::check);
        m_checkBar = new Ui::ActivityBar;
        m_checkBar->hide();
        m_checkText = new Ui::Text({}, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
        m_checkText->setWordWrap(true);
        m_checkText->setText(tr("Shows which fields are there and how many networks they hold, never their values. "
                                "1Password may ask you to approve."));
        auto *checkRow = new QVBoxLayout;
        checkRow->setSpacing(6);
        auto *checkButtons = new QHBoxLayout;
        checkButtons->addWidget(m_check);
        checkButtons->addWidget(m_checkBar, 1, Qt::AlignVCenter);
        checkRow->addLayout(checkButtons);
        checkRow->addWidget(m_checkText);
        op->addLayout(checkRow, op->rowCount(), 1);
    }

    // ---- what the kind needs besides
    if (m_stack == u"openvpn" && !m_local) {
        // the configuration is a file attached to the item: no path is kept
        QGridLayout *g = addSection(u"OpenVPN"_s, tr("The configuration is a file attached to the item. TunnelDeck "
                                                    "reads it from there each time it connects and keeps no copy of "
                                                    "it."));
        auto *words = new Ui::Text(tr("Configuration"), 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
        m_configText = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Secondary);
        m_configText->setWordWrap(true);
        // the whole width beside its label, as a field has
        m_configText->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        m_configText->setText(tr("Read the item to see whether it has one, or store one now."));
        m_storeButton = new Ui::Button(tr("Store in 1Password…"), Ui::Button::Kind::Tinted);
        m_storeButton->setGlyph(Icons::Name::Folder);
        m_storeButton->setAccessibleDescription(
            tr("Chooses an OpenVPN configuration and attaches it to the item, in place of the one it has"));
        connect(m_storeButton, &QPushButton::clicked, this, &ProfileForm::chooseConfiguration);
        m_storeBar = new Ui::ActivityBar;
        m_storeBar->hide();
        auto *buttons = new QHBoxLayout;
        buttons->addWidget(m_storeButton);
        buttons->addWidget(m_storeBar, 1, Qt::AlignVCenter);
        buttons->addStretch(1);
        g->addWidget(words, 0, 0, Qt::AlignRight | Qt::AlignTop);
        g->addWidget(m_configText, 0, 1);
        g->addLayout(buttons, 1, 1);
    } else if (m_stack == u"openvpn") {
        QGridLayout *g = addSection(u"OpenVPN"_s);
        Ui::Field *file =
            addField(g, u"ovpn_file"_s, tr("Configuration"), tr("Needed"), fieldHint(u"ovpn_file"_s, m_stack), true);
        auto *choose = new Ui::Button(tr("Choose…"));
        choose->setGlyph(Icons::Name::Folder);
        connect(choose, &QPushButton::clicked, this, &ProfileForm::chooseOvpn);
        const int row = g->indexOf(file);
        int r = 0, c = 0, rs = 0, cs = 0;
        g->getItemPosition(row, &r, &c, &rs, &cs);
        g->addWidget(choose, r, 2);
    } else if (m_stack == u"ipsec") {
        QGridLayout *g = addSection(u"IPsec"_s, tr("A pre-shared key and a user name: XAuth in IKEv1, EAP-MSCHAPv2 in "
                                                  "IKEv2. The proposals are written as strongSwan does."));
        m_ikeVersion = new Ui::Segmented({u"IKEv1"_s, u"IKEv2"_s});
        m_ikeVersion->setAccessibleDescription(tr("IKE version"));
        m_ikeVersion->setCurrent(profile[u"ike_version"_s].toInt(1) == 2 ? 1 : 0);
        connect(m_ikeVersion, &Ui::Segmented::currentChanged, this, &ProfileForm::edited);
        const int versionAt = g->rowCount();
        g->addWidget(new Ui::Text(tr("IKE version"), 1.0, QFont::Normal, Ui::Text::Ink::Secondary), versionAt, 0,
                     Qt::AlignRight | Qt::AlignVCenter);
        g->addWidget(m_ikeVersion, versionAt, 1, Qt::AlignLeft);
        addField(g, u"ike"_s, tr("IKE proposals"), u"aes256-sha256-modp2048"_s, {}, true);
        addField(g, u"esp"_s, tr("ESP proposals"), u"aes256-sha256"_s, {}, true);
    } else if (m_stack == u"sonicwall") {
        addSection(u"SonicWall SSL VPN"_s,
                   tr("What NetExtender and Mobile Connect connect to. When the gateway asks for the code of an "
                      "authenticator app, it is typed here as the connection comes up%1")
                       .arg(m_local ? u"."_s : tr(", or read from the item when it has a one-time password field.")));
    } else if (m_stack == u"cisco") {
        const QJsonObject defaults = m_data[u"defaults"_s].toObject();
        QGridLayout *g = addSection(u"Cisco Secure Access"_s,
                                    m_local ? tr("Signs in through a browser window, which TunnelDeck fills in with "
                                                 "the account kept here.")
                                            : tr("Signs in through a browser window, which TunnelDeck fills in with "
                                                 "the item's account."));
        addField(g, u"server"_s, tr("Server"), u"vpn.example.com"_s, {}, true);
        addField(g, u"usergroup"_s, tr("Group"), u"STAFF"_s, tr("What comes after the server in the address."),
                 true);
        QStringList hosts;
        for (const QJsonValue &h : defaults[u"idp_hosts"_s].toArray())
            hosts.append(h.toString());
        addField(g, u"idp_hosts"_s, tr("Sign-in pages"), hosts.join(u", "_s),
                 tr("The hosts whose pages may be filled in, separated by commas."), true);
        Ui::Field *agent = addField(g, u"web_user_agent"_s, tr("Browser name"), tr("Chrome's, as before"),
                                    tr("How the sign-in page sees the browser. Change it only if the sign-in "
                                       "refuses this one."),
                                    true);
        m_browserAgent = new Ui::Switch;
        m_browserAgent->setAccessibleName(tr("Use the browser's own"));
        connect(m_browserAgent, &QAbstractButton::toggled, this, [this, agent](bool own) {
            agent->setEnabled(!own);
            edited();
        });
        auto *ownRow = new QHBoxLayout;
        ownRow->setSpacing(10);
        ownRow->addWidget(m_browserAgent);
        ownRow->addWidget(new Ui::Text(tr("Use the browser's own"), 0.95));
        ownRow->addStretch(1);
        g->addLayout(ownRow, g->rowCount(), 1);
    }

    // ---- its hours
    QGridLayout *keep = addSection(tr("Keep Connected"),
                                   tr("While TunnelDeck is open, a connection that drops in these hours is connected "
                                      "again: right away, after a minute and after five more. If none of them works, "
                                      "or the gateway refuses the credentials, it stays disconnected."));
    m_keepUp = new KeepUpEditor;
    m_keepUp->setValue(profile[u"keep_up"_s].toObject());
    connect(m_keepUp, &KeepUpEditor::changed, this, &ProfileForm::edited);
    keep->addWidget(m_keepUp, keep->rowCount(), 0, 1, 2);

    // ---- the item's fields
    if (!m_local)
        addItemFields(m_data[u"fields"_s].toObject()[m_stack].toArray());
    m_formLayout->addStretch(1);

    // ---- what it holds now
    m_fields[u"name"_s]->setText(profile[u"name"_s].toString());
    if (m_local) {
        const QJsonObject values = cred[u"fields"_s].toObject();
        for (auto it = values.begin(); it != values.end(); ++it) {
            if (Ui::Field *f = m_fields.value(u"local:"_s + it.key()); f && !Secrets.contains(it.key()))
                f->setText(it.value().toString());
        }
    } else {
        m_fields[u"vault"_s]->setText(cred[u"vault"_s].toString());
        m_fields[u"item"_s]->setText(cred[u"item"_s].toString());
        m_fields[u"account"_s]->setText(cred[u"account"_s].toString());
    }
    for (const QString &key : {u"ovpn_file"_s, u"ike"_s, u"esp"_s, u"server"_s, u"usergroup"_s}) {
        if (Ui::Field *f = m_fields.value(key))
            f->setText(profile[key].toString());
    }
    if (Ui::Field *f = m_fields.value(u"idp_hosts"_s)) {
        QStringList hosts;
        for (const QJsonValue &h : profile[u"idp_hosts"_s].toArray())
            hosts.append(h.toString());
        f->setText(hosts.join(u", "_s));
    }
    if (Ui::Field *f = m_fields.value(u"web_user_agent"_s)) {
        const QJsonValue agent = profile[u"web_user_agent"_s];
        // empty: the browser's own; absent: the default
        const bool own = agent.isString() && agent.toString().isEmpty();
        m_browserAgent->setCheckedQuietly(own);
        f->setEnabled(!own);
        f->setText(agent.toString());
    }
    const QJsonObject aliases = profile[u"aliases"_s].toObject();
    for (auto it = m_fields.cbegin(); it != m_fields.cend(); ++it) {
        if (it.key().startsWith(u"alias:"))
            it.value()->setText(aliases[it.key().mid(6)].toString());
    }

    connect(m_fields[u"name"_s], &Ui::Field::textEdited, this, &ProfileForm::updateHeader);
    m_baseline = draft();
    clearProblems();
    setStatus({});
    updateHeader();
    edited();
}

QGridLayout *ProfileForm::addSection(const QString &title, const QString &intro)
{
    m_formLayout->addSpacing(8);
    m_formLayout->addWidget(new Ui::Text(title, 1.0, QFont::DemiBold));
    auto *card = new Ui::Card;
    card->setRadius(12);
    auto *inside = new QVBoxLayout(card);
    inside->setContentsMargins(16, 14, 16, 14);
    inside->setSpacing(10);
    if (!intro.isEmpty()) {
        auto *words = new Ui::Text(intro, 0.92, QFont::Normal, Ui::Text::Ink::Secondary);
        words->setWordWrap(true);
        inside->addWidget(words);
    }
    auto *grid = new QGridLayout;
    grid->setHorizontalSpacing(12);
    grid->setVerticalSpacing(6);
    grid->setColumnMinimumWidth(0, 110);
    grid->setColumnStretch(1, 1);
    inside->addLayout(grid);
    m_formLayout->addWidget(card);
    return grid;
}

Ui::Field *ProfileForm::addField(QGridLayout *grid, const QString &key, const QString &label,
                                   const QString &placeholder, const QString &hint, bool mono)
{
    const int row = grid->rowCount();
    auto *field = new Ui::Field(placeholder);
    field->setObjectName(key);
    field->setMono(mono);
    field->edit()->setAccessibleName(label);
    connect(field, &Ui::Field::textEdited, this, &ProfileForm::edited);
    connect(field->edit(), &QLineEdit::returnPressed, this, &ProfileForm::save);
    auto *words = new Ui::Text(label, 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    words->setBuddy(field->edit());
    grid->addWidget(words, row, 0, Qt::AlignRight | Qt::AlignVCenter);
    grid->addWidget(field, row, 1);
    int next = row + 1;
    if (!hint.isEmpty()) {
        auto *help = new Ui::Text(hint, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
        help->setWordWrap(true);
        grid->addWidget(help, next++, 1);
    }
    auto *note = new Ui::Text({}, 0.9);
    note->setTone(Tone::Failed);
    note->setWordWrap(true);
    note->hide();
    grid->addWidget(note, next, 1);
    m_fields.insert(key, field);
    m_notes.insert(key, note);
    return field;
}

void ProfileForm::addItemFields(const QJsonArray &fields)
{
    m_formLayout->addSpacing(8);
    m_formLayout->addWidget(new Ui::Text(tr("The Item's Fields"), 1.0, QFont::DemiBold));
    auto *card = new Ui::Card;
    card->setRadius(12);
    auto *inside = new QVBoxLayout(card);
    inside->setContentsMargins(16, 14, 16, 14);
    inside->setSpacing(10);
    auto *intro = new Ui::Text(tr("The names TunnelDeck looks for in the item. When yours has another name for one, "
                                  "write it beside it."),
                               0.92, QFont::Normal, Ui::Text::Ink::Secondary);
    intro->setWordWrap(true);
    inside->addWidget(intro);
    auto *grid = new QGridLayout;
    grid->setHorizontalSpacing(10);
    grid->setVerticalSpacing(8);
    grid->setColumnStretch(1, 1);
    int row = 0;
    for (const QJsonValue &v : fields) {
        const QString name = v[u"name"_s].toString();
        const bool required = v[u"required"_s].toBool();
        auto *mark = new Mark;
        mark->setToolTip(required ? tr("Needed") : tr("Optional"));
        auto *title = new QHBoxLayout;
        title->setSpacing(6);
        auto *code = new Ui::Text(name);
        code->setFont(Theme::mono(0.95, QFont::DemiBold));
        title->addWidget(code);
        if (required)
            title->addWidget(new Ui::Text(tr("needed"), 0.85, QFont::Normal, Ui::Text::Ink::Faint));
        title->addStretch(1);
        auto *hint = new Ui::Text(fieldHint(name, m_stack), 0.88, QFont::Normal, Ui::Text::Ink::Faint);
        hint->setWordWrap(true);
        auto *words = new QVBoxLayout;
        words->setSpacing(1);
        words->addLayout(title);
        words->addWidget(hint);
        auto *alias = new Ui::Field(tr("the same"));
        alias->setObjectName(u"alias:"_s + name);
        alias->setMono(true);
        alias->setFixedWidth(170);
        alias->edit()->setAccessibleName(tr("Name of %1 in the item").arg(name));
        connect(alias, &Ui::Field::textEdited, this, &ProfileForm::edited);
        grid->addWidget(mark, row, 0, Qt::AlignTop | Qt::AlignHCenter);
        grid->addLayout(words, row, 1);
        grid->addWidget(alias, row, 2, Qt::AlignTop);
        m_fields.insert(u"alias:"_s + name, alias);
        m_markLabels.insert(name, mark);
        ++row;
    }
    inside->addLayout(grid);
    m_labels = new Ui::Text({}, 0.88, QFont::Normal, Ui::Text::Ink::Secondary);
    m_labels->setWordWrap(true);
    m_labels->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_labels->hide();
    inside->addWidget(m_labels);
    m_formLayout->addWidget(card);
}

void ProfileForm::addLocalFields(const QJsonArray &fields)
{
    const QString kind = m_data[u"secrets"_s][u"kind"_s].toString();
    const QString where = kind == u"keychain" ? tr("the macOS keychain")
        : kind == u"keyring"                  ? tr("the keyring of your session")
                                              : tr("TunnelDeck's passwords file");
    QGridLayout *grid = addSection(tr("On This Computer"),
                                   tr("Kept by TunnelDeck: the password and the pre-shared key in %1, the rest in its "
                                      "settings. Saved passwords are never shown again.")
                                       .arg(where));
    for (const QJsonValue &v : fields) {
        const QString name = v[u"name"_s].toString();
        // the OpenVPN section has it
        if (name == u"ovpn_file")
            continue;
        const bool required = v[u"required"_s].toBool();
        const bool secret = Secrets.contains(name);
        const bool kept = m_stored.contains(name);
        QString placeholder = localExample(name, m_stack);
        if (secret && kept)
            placeholder = tr("Saved: type to replace it");
        else if (placeholder.isEmpty() || secret)
            placeholder = required ? tr("Needed") : tr("Optional");
        Ui::Field *f = addField(grid, u"local:"_s + name, localLabel(name), placeholder, fieldHint(name, m_stack),
                                isMono(name));
        if (!secret)
            continue;
        f->edit()->setEchoMode(QLineEdit::Password);
        f->edit()->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
        if (!kept)
            continue;
        auto *forget = new Ui::Button(tr("Forget"), Ui::Button::Kind::Link);
        forget->setTone(Tone::Failed);
        forget->setAccessibleName(tr("Forget the saved %1").arg(localLabel(name).toLower()));
        connect(forget, &QPushButton::clicked, this, [this, name, f, forget] {
            m_forget.insert(name);
            f->setText({});
            f->edit()->setPlaceholderText(tr("Forgotten when you save"));
            forget->hide();
            edited();
        });
        int r = 0, c = 0, rs = 0, cs = 0;
        grid->getItemPosition(grid->indexOf(f), &r, &c, &rs, &cs);
        grid->addWidget(forget, r, 2);
        m_forgetButtons.insert(name, forget);
    }
}

void ProfileForm::setSource(bool local)
{
    if (!m_form || local == m_local)
        return;
    QJsonObject p = draft();
    m_kept.insert(source(), p[u"credential"_s]);
    const QString to = local ? u"local"_s : u"1password"_s;
    p[u"credential"_s] = m_kept.value(to, local ? QJsonValue(QJsonObject{{u"source"_s, to}})
                                                : QJsonValue(QJsonObject{{u"source"_s, to}, {u"vault"_s, u""_s},
                                                                         {u"item"_s, u""_s}}));
    // still the same profile, with what it was saved as
    const QJsonObject original = m_original;
    const QJsonObject baseline = m_baseline;
    m_switching = true;
    build(p, m_drafting);
    m_switching = false;
    m_original = original;
    m_baseline = baseline;
    edited();
}

QJsonObject ProfileForm::pendingSecrets() const
{
    QJsonObject out;
    if (!m_local)
        return out;
    for (const QString &name : Secrets) {
        const Ui::Field *f = m_fields.value(u"local:"_s + name);
        // what is typed is taken as it is: spaces may belong to it
        if (f && !f->edit()->text().isEmpty())
            out[name] = f->edit()->text();
        else if (m_forget.contains(name))
            out[name] = QJsonValue::Null;
    }
    return out;
}

QString ProfileForm::text(const QString &key) const
{
    const Ui::Field *f = m_fields.value(key);
    return f ? f->text().trimmed() : QString();
}

QJsonObject ProfileForm::draft() const
{
    QJsonObject p = m_original;
    p[u"stack"_s] = m_stack;
    p[u"name"_s] = text(u"name"_s);
    if (m_primary && m_primary->isChecked())
        p[u"primary"_s] = true;
    else
        p.remove(u"primary"_s);
    // "all" is not this switch's to take away
    if (m_follow && m_follow->isChecked())
        p[u"routing"_s] = u"automatic"_s;
    else if (p.value(u"routing"_s).toString() == u"automatic")
        p.remove(u"routing"_s);

    if (m_local) {
        // never a secret: those go to the keychain
        QJsonObject fields;
        for (auto it = m_fields.cbegin(); it != m_fields.cend(); ++it) {
            const QString name = it.key().mid(6);
            if (it.key().startsWith(u"local:") && !Secrets.contains(name) && !it.value()->text().trimmed().isEmpty())
                fields[name] = it.value()->text().trimmed();
        }
        QJsonObject cred{{u"source"_s, u"local"_s}};
        if (!fields.isEmpty())
            cred[u"fields"_s] = fields;
        p[u"credential"_s] = cred;
    } else {
        QJsonObject cred = p[u"credential"_s].toObject();
        if (cred[u"source"_s].toString() != u"1password")
            cred = {};
        cred[u"source"_s] = u"1password"_s;
        cred[u"vault"_s] = text(u"vault"_s);
        cred[u"item"_s] = text(u"item"_s);
        if (text(u"account"_s).isEmpty())
            cred.remove(u"account"_s);
        else
            cred[u"account"_s] = text(u"account"_s);
        p[u"credential"_s] = cred;
    }

    // the aliases of fields not shown stay as they were
    QJsonObject aliases = p[u"aliases"_s].toObject();
    for (auto it = m_fields.cbegin(); it != m_fields.cend(); ++it) {
        if (!it.key().startsWith(u"alias:"))
            continue;
        const QString name = it.key().mid(6);
        const QString alias = it.value()->text().trimmed();
        if (alias.isEmpty() || alias == name)
            aliases.remove(name);
        else
            aliases[name] = alias;
    }
    if (aliases.isEmpty())
        p.remove(u"aliases"_s);
    else
        p[u"aliases"_s] = aliases;

    if (m_keepUp) {
        const QJsonObject keep = m_keepUp->value();
        if (keep.isEmpty())
            p.remove(u"keep_up"_s);
        else
            p[u"keep_up"_s] = keep;
    }

    if (m_stack == u"openvpn") {
        // a file is named only by a connection kept here: the item has its own
        if (!m_local || text(u"ovpn_file"_s).isEmpty())
            p.remove(u"ovpn_file"_s);
        else
            p[u"ovpn_file"_s] = text(u"ovpn_file"_s);
    } else if (m_stack == u"ipsec") {
        // 1 is what is meant when it is not there
        if (m_ikeVersion && m_ikeVersion->current() == 1)
            p[u"ike_version"_s] = 2;
        else
            p.remove(u"ike_version"_s);
        p[u"ike"_s] = text(u"ike"_s);
        p[u"esp"_s] = text(u"esp"_s);
    } else if (m_stack == u"cisco") {
        p[u"server"_s] = text(u"server"_s);
        p[u"usergroup"_s] = text(u"usergroup"_s);
        const QStringList hosts = words(text(u"idp_hosts"_s));
        if (hosts.isEmpty())
            p.remove(u"idp_hosts"_s);
        else
            p[u"idp_hosts"_s] = QJsonArray::fromStringList(hosts);
        if (m_browserAgent && m_browserAgent->isChecked())
            p[u"web_user_agent"_s] = u""_s;
        else if (text(u"web_user_agent"_s).isEmpty())
            p.remove(u"web_user_agent"_s);
        else
            p[u"web_user_agent"_s] = text(u"web_user_agent"_s);
    }
    return p;
}

bool ProfileForm::isDirty() const
{
    return m_form && (draft() != m_baseline || !pendingSecrets().isEmpty());
}

void ProfileForm::edited()
{
    const bool dirty = isDirty();
    m_save->setText(m_drafting ? tr("Add") : tr("Save"));
    m_save->setEnabled((m_drafting || dirty) && !m_savingSecrets);
    m_discard->setText(m_drafting ? tr("Cancel") : tr("Discard Changes"));
    m_discard->setEnabled((m_drafting || dirty) && !m_savingSecrets);
    if (dirty)
        m_fade.stop();
}

void ProfileForm::updateHeader()
{
    const bool busy = !m_drafting && m_busy.contains(m_replacing);
    m_remove->setVisible(m_form && !m_drafting);
    m_remove->setEnabled(!busy);
    m_remove->setToolTip(busy ? tr("Disconnect it first") : QString());
    if (!m_form)
        return;
    const QString name = text(u"name"_s);
    if (m_avatar) {
        QStringList others = names();
        if (!m_drafting)
            others.removeOne(m_original[u"name"_s].toString());
        const QString initials = Theme::initials(name, others << name);
        m_avatar->set(initials.isEmpty() ? u"+"_s : initials, m_drafting ? u"\x1fnew"_s : m_replacing, m_drafting);
        m_title->setTextIfChanged(name.isEmpty() ? tr("New Connection") : name);
    }
    const QString note = tr("Connected now: changes take effect the next time it connects.");
    if (m_headless) {
        m_subtitle->setTextIfChanged(note);
        m_subtitle->setVisible(busy);
        return;
    }
    QString line = kindLabel(m_stack);
    if (busy)
        line = tr("%1 · connected now: changes take effect the next time it connects", "kind · note").arg(line);
    m_subtitle->setTextIfChanged(line);
}

bool ProfileForm::save()
{
    if (m_savingSecrets)
        return false;
    if (!m_form || (!m_drafting && !isDirty()))
        return true;
    clearProblems();
    const QJsonObject secrets = pendingSecrets();
    QString id = m_replacing;
    if (m_drafting || draft() != m_baseline) {
        const QJsonObject result = m_store->putProfile(draft(), m_replacing);
        if (!result[u"ok"_s].toBool()) {
            refuse(result[u"field"_s].toString(), result[u"error"_s].toString());
            return false;
        }
        m_adding = m_adding || m_drafting;
        id = result[u"id"_s].toString();
        // what the library made of it: tidied, with its id
        const QJsonObject fresh = m_store->load();
        if (fresh[u"ok"_s].toBool()) {
            m_data = fresh;
            m_profiles = fresh[u"profiles"_s].toArray();
        }
    }
    m_drafting = false;
    if (secrets.isEmpty()) {
        m_adding = false;
        showProfile(id);
        setStatus(tr("Saved."), int(Tone::Up));
        m_fade.start();
        emit saved(id);
        return true;
    }
    // The profile is saved; the form stays as it is, a saved profile with
    // its secrets still to go
    m_replacing = id;
    for (const QJsonValue &v : std::as_const(m_profiles)) {
        if (v[u"id"_s].toString() == id)
            m_original = v.toObject();
    }
    m_baseline = draft();
    updateHeader();
    saveSecrets(secrets);
    return false;
}

void ProfileForm::saveSecrets(const QJsonObject &secrets)
{
    m_savingSecrets = true;
    m_fade.stop();
    setStatus(secrets.contains(u"psk"_s) && !secrets.contains(u"password"_s) ? tr("Saving the pre-shared key…")
                                                                             : tr("Saving the password…"),
              int(Tone::Busy));
    edited();
    m_store->putSecrets(++m_secretsToken, m_replacing, secrets);
}

void ProfileForm::secretsSaved(int token, const QJsonObject &result)
{
    if (token != m_secretsToken || !m_savingSecrets)
        return;
    m_savingSecrets = false;
    const QString id = m_replacing;
    if (result[u"ok"_s].toBool()) {
        const QJsonObject fresh = m_store->load();
        if (fresh[u"ok"_s].toBool()) {
            m_data = fresh;
            m_profiles = fresh[u"profiles"_s].toArray();
        }
        m_adding = false;
        showProfile(id);
        setStatus(tr("Saved."), int(Tone::Up));
        m_fade.start();
        emit saved(id);
        return;
    }
    const QString error = result[u"error"_s].toString();
    const ServiceText::Vault vault = ServiceText::vault(error);
    if (vault != ServiceText::Vault::Fine) {
        const auto mode = vault == ServiceText::Vault::Missing ? VaultPrompt::Mode::Create : VaultPrompt::Mode::Unlock;
        if (VaultPrompt::ask(m_store, mode, window())) {
            saveSecrets(pendingSecrets());
            return;
        }
    }
    const QString why = ServiceText::translate(error);
    if (m_adding)
        setStatus(tr("%1 was added, but not its password: %2").arg(m_original[u"name"_s].toString(), why),
                  int(Tone::Failed));
    else
        setStatus(tr("The password was not saved: %1").arg(why), int(Tone::Failed));
    edited();
}

void ProfileForm::discard()
{
    if (m_drafting) {
        clearForm();
        emit cancelled();
        return;
    }
    build(m_original, false);
}

bool ProfileForm::settle()
{
    if (!isDirty())
        return true;
    QMessageBox box(QMessageBox::Question, window()->windowTitle(),
                    m_drafting ? tr("Add the new connection?") : tr("Save the changes to %1?").arg(m_original[u"name"_s].toString()),
                    QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel, this);
    box.setTextFormat(Qt::PlainText);
    box.setDefaultButton(QMessageBox::Save);
    // a sheet on the window
    box.setWindowModality(Qt::WindowModal);
    switch (box.exec()) {
    case QMessageBox::Save:
        return save();
    case QMessageBox::Discard:
        if (m_drafting)
            clearForm();
        else
            build(m_original, false);
        return true;
    default:
        return false;
    }
}

void ProfileForm::removeCurrent()
{
    if (m_drafting || m_replacing.isEmpty() || m_busy.contains(m_replacing))
        return;
    const QString name = m_original[u"name"_s].toString();
    QMessageBox box(QMessageBox::Warning, window()->windowTitle(), tr("Remove %1?").arg(name),
                    QMessageBox::Cancel, this);
    box.setTextFormat(Qt::PlainText);
    box.setInformativeText(m_local ? tr("Its passwords go from this computer too.") : tr("Its item stays in 1Password."));
    QPushButton *remove = box.addButton(tr("Remove"), QMessageBox::DestructiveRole);
    box.setDefaultButton(QMessageBox::Cancel);
    box.setWindowModality(Qt::WindowModal);
    box.exec();
    if (box.clickedButton() != remove)
        return;
    const QString id = m_replacing;
    const QJsonObject result = m_store->removeProfile(id);
    if (!result[u"ok"_s].toBool()) {
        setStatus(ServiceText::translate(result[u"error"_s].toString()), int(Tone::Failed));
        return;
    }
    const QJsonObject fresh = m_store->load();
    if (fresh[u"ok"_s].toBool()) {
        m_data = fresh;
        m_profiles = fresh[u"profiles"_s].toArray();
    }
    clearForm();
    emit removed(id);
}

void ProfileForm::check()
{
    if (!m_form)
        return;
    ++m_token;
    m_check->setEnabled(false);
    m_checkBar->show();
    m_checkText->setTone(Tone::Busy);
    m_checkText->setText(tr("Reading the item… 1Password may ask you to approve."));
    m_store->check(m_token, draft());
}

void ProfileForm::checked(int token, const QJsonObject &result)
{
    if (token != m_token || !m_form)
        return;
    m_check->setEnabled(true);
    m_checkBar->hide();
    if (!result[u"ok"_s].toBool()) {
        m_checkText->setTone(Tone::Failed);
        m_checkText->setText(ServiceText::translate(result[u"error"_s].toString()));
        return;
    }
    for (const QJsonValue &v : result[u"fields"_s].toArray()) {
        const QString name = v[u"name"_s].toString();
        const QString found = v[u"found"_s].toString();
        const QString state = !found.isEmpty() ? u"found"_s
            : v[u"required"_s].toBool()        ? u"missing"_s
                                               : u"optional"_s;
        m_marks.insert(name, state);
        if (auto *mark = static_cast<Mark *>(m_markLabels.value(name))) {
            mark->set(state);
            mark->setToolTip(state == u"found"     ? tr("Found as %1").arg(found)
                             : state == u"missing" ? tr("Needed, and not in the item")
                                                   : tr("Not in the item: that is fine"));
        }
    }
    QStringList labels;
    for (const QJsonValue &l : result[u"labels"_s].toArray())
        labels.append(l.toString());
    m_labels->setText(tr("Filled in the item: %1").arg(labels.isEmpty() ? tr("nothing") : labels.join(u", "_s)));
    m_labels->show();

    const QString unreadable = result[u"configuration_problem"_s].toString();
    if (m_configText) {
        showConfiguration(result[u"configurations"_s].toArray(), unreadable);
        m_formerFile = result[u"former_file"_s].toString();
    }
    const QString title = result[u"title"_s].toString();
    const QString problem = unreadable.isEmpty() ? result[u"problem"_s].toString() : unreadable;
    if (!problem.isEmpty()) {
        m_checkText->setTone(Tone::Failed);
        m_checkText->setText(tr("%1 was read, but it would not connect: %2")
                                 .arg(title, ServiceText::translate(problem)));
        return;
    }
    const int routes = result[u"routes"_s].toInt();
    QStringList facts;
    if (m_follow && m_follow->isChecked())
        facts.append(tr("the networks the server offers"));
    else
        facts.append(routes == 0 ? tr("no networks, so the tunnel comes up without routes")
                                 : tr("%n network(s)", nullptr, routes));
    if (const int n = result[u"excluded"_s].toInt())
        facts.append(tr("%n kept local", nullptr, n));
    if (const int n = result[u"dns_servers"_s].toInt())
        facts.append(tr("%n DNS server(s)", nullptr, n));
    if (const int n = result[u"dns_domains"_s].toInt())
        facts.append(tr("%n domain(s)", nullptr, n));
    // in the language of the app, which the system's region may not be
    const QString list = facts.size() == 1
        ? facts.first()
        : tr("%1 and %2", "the end of a list").arg(facts.mid(0, facts.size() - 1).join(tr(", ", "between items of a list")), facts.last());
    m_checkText->setTone(Tone::Up);
    m_checkText->setText(tr("%1 was read: %2.").arg(title, list));
}

void ProfileForm::chooseOvpn()
{
    QString start = text(u"ovpn_file"_s);
    if (start.startsWith(u"~/"))
        start = QDir::homePath() + start.mid(1);
    const QString file = QFileDialog::getOpenFileName(this, tr("Choose the OpenVPN Configuration"), start,
                                                      tr("OpenVPN configurations (*.ovpn *.conf);;All files (*)"));
    if (file.isEmpty())
        return;
    QString shown = QDir::cleanPath(file);
    const QString home = QDir::homePath() + u'/';
    if (shown.startsWith(home))
        shown = u"~/"_s + shown.mid(home.size());
    m_fields[u"ovpn_file"_s]->setText(shown);
    m_fields[u"ovpn_file"_s]->setProblem(false);
    edited();
}

QString ProfileForm::configurationText() const
{
    return m_configText ? m_configText->text() : QString();
}

// What the item has attached, as a look at it or a store just told.
void ProfileForm::showConfiguration(const QJsonArray &attached, const QString &problem)
{
    if (!m_configText)
        return;
    m_storeButton->setText(attached.isEmpty() ? tr("Store in 1Password…") : tr("Replace…"));
    if (attached.isEmpty()) {
        m_configText->setTone(Tone::Warning);
        m_configText->setText(tr("The item has no configuration yet: store one to connect."));
    } else if (!problem.isEmpty()) {
        m_configText->setTone(Tone::Failed);
        m_configText->setText(ServiceText::translate(problem));
    } else {
        const QJsonObject file = attached.first().toObject();
        m_configText->setTone(Tone::Up);
        // in whole kilobytes: the language of the app may not be the system's region
        const qint64 kilobytes = qMax<qint64>(1, (qint64(file[u"size"_s].toDouble()) + 512) / 1024);
        m_configText->setText(tr("In the item: %1 (%2 KB)").arg(file[u"name"_s].toString()).arg(kilobytes));
    }
}

void ProfileForm::refuseConfiguration(const QString &why)
{
    if (!m_configText)
        return;
    m_storeButton->setEnabled(true);
    m_storeBar->hide();
    m_configText->setTone(Tone::Failed);
    m_configText->setText(why);
}

void ProfileForm::chooseConfiguration()
{
    // where it was read from before it went to the item, when that is known
    QString start = m_original[u"ovpn_file"_s].toString();
    if (start.isEmpty())
        start = m_formerFile;
    if (start.startsWith(u"~/"))
        start = QDir::homePath() + start.mid(1);
    const QString file = QFileDialog::getOpenFileName(this, tr("Choose the OpenVPN Configuration"), start,
                                                      tr("OpenVPN configurations (*.ovpn *.conf);;All files (*)"));
    if (!file.isEmpty())
        storeConfiguration(file);
}

void ProfileForm::storeConfiguration(const QString &path, bool confirmed)
{
    if (!m_form || !m_configText || !m_storeButton->isEnabled())
        return;
    for (const QString &field : {u"vault"_s, u"item"_s}) {
        if (text(field).isEmpty()) {
            m_fields[field]->setProblem(true);
            refuseConfiguration(tr("The vault's and the item's names are needed first."));
            return;
        }
    }
    const QJsonObject found = m_store->inspectOvpn(path);
    if (!found[u"ok"_s].toBool()) {
        refuseConfiguration(ServiceText::translate(found[u"error"_s].toString()));
        return;
    }
    QStringList missing;
    for (const QJsonValue &v : found[u"missing"_s].toArray())
        missing.append(v.toString());
    if (!missing.isEmpty()) {
        refuseConfiguration(tr("Not stored: it names files that are not in its folder (%1). Put them beside it and "
                               "choose it again.")
                                .arg(missing.join(u", "_s)));
        return;
    }
    if (const QString problem = found[u"problem"_s].toString(); !problem.isEmpty()) {
        refuseConfiguration(tr("Not stored: it would not connect. %1").arg(ServiceText::translate(problem)));
        return;
    }
    if (!confirmed) {
        QStringList facts;
        if (const QString server = found[u"server"_s].toString(); !server.isEmpty())
            facts.append(tr("It connects to %1.").arg(server));
        QStringList inline_;
        for (const QJsonValue &v : found[u"embedded"_s].toArray())
            inline_.append(v.toString());
        if (!inline_.isEmpty())
            facts.append(tr("The files it names go inside it: %1.").arg(inline_.join(u", "_s)));
        if (found[u"has_credentials"_s].toBool())
            facts.append(tr("The user name and password written in it are not used: the item's fields are."));
        facts.append(tr("A configuration the item already has is replaced. Nothing else in the item changes."));
        facts.append(tr("1Password may ask you to approve, twice."));
        QMessageBox box(QMessageBox::Question, window()->windowTitle(),
                        tr("Store this configuration in %1?").arg(text(u"item"_s)), QMessageBox::Cancel, this);
        box.setTextFormat(Qt::PlainText);
        box.setInformativeText(facts.join(u'\n'));
        QPushButton *store = box.addButton(tr("Store"), QMessageBox::AcceptRole);
        box.setDefaultButton(store);
        box.setWindowModality(Qt::WindowModal);
        box.exec();
        if (box.clickedButton() != store)
            return;
    }
    m_storeButton->setEnabled(false);
    m_storeBar->show();
    m_configText->setTone(Tone::Busy);
    m_configText->setText(tr("Storing it in the item… 1Password may ask you to approve."));
    m_store->storeOvpn(++m_storeToken, draft(), path);
}

void ProfileForm::ovpnStored(int token, const QJsonObject &result)
{
    if (token != m_storeToken || !m_form || !m_configText)
        return;
    if (!result[u"ok"_s].toBool()) {
        refuseConfiguration(tr("Not stored: %1").arg(ServiceText::translate(result[u"error"_s].toString())));
        return;
    }
    m_storeButton->setEnabled(true);
    m_storeBar->hide();
    showConfiguration(QJsonArray{result}, {});
    // what an earlier look at the item said of it no longer holds
    if (m_checkText) {
        m_checkText->setTone(Tone::Idle);
        m_checkText->setText(tr("Shows which fields are there and how many networks they hold, never their values. "
                                "1Password may ask you to approve."));
    }
    m_configText->setText(tr("%1 The file it came from is not read any more: it can be deleted.")
                              .arg(m_configText->text()));
}

void ProfileForm::refuse(const QString &field, const QString &error)
{
    // what is kept here is refused by the name of its field
    const QString key = m_fields.contains(u"local:"_s + field) ? u"local:"_s + field : field;
    if (m_local && m_fields.contains(key) && (key != field || error.endsWith(u": empty"))) {
        Ui::Field *f = m_fields.value(key);
        Ui::Text *note = m_notes.value(key);
        // "invalid <field>: <reason>"
        const QString reason = error.section(u": "_s, 1);
        const QString words = localProblem(field);
        f->setProblem(true);
        note->setText(reason == u"empty"   ? tr("Needed for this kind of connection.")
                      : !words.isEmpty() ? words
                                         : ServiceText::translate(reason.isEmpty() ? error : reason));
        note->show();
        f->setFocus();
        m_scroll->ensureWidgetVisible(f, 20, 60);
        setStatus(tr("Not saved: see the field in red."), int(Tone::Failed));
        return;
    }
    const QString words = problemFor(field);
    Ui::Field *f = m_fields.value(field);
    Ui::Text *note = m_notes.value(field);
    if (f && note && !words.isEmpty()) {
        f->setProblem(true);
        note->setText(words);
        note->show();
        f->setFocus();
        m_scroll->ensureWidgetVisible(f, 20, 60);
        setStatus(tr("Not saved: see the field in red."), int(Tone::Failed));
        return;
    }
    setStatus(tr("Not saved: %1").arg(words.isEmpty() ? ServiceText::translate(error) : words), int(Tone::Failed));
}

void ProfileForm::clearProblems()
{
    for (Ui::Field *f : std::as_const(m_fields))
        f->setProblem(false);
    for (Ui::Text *note : std::as_const(m_notes))
        note->hide();
}

void ProfileForm::setStatus(const QString &text, int tone)
{
    if (tone < 0)
        m_status->setInk(Ui::Text::Ink::Secondary);
    else
        m_status->setTone(Tone(tone));
    m_status->setText(text);
}

QString ProfileForm::status() const
{
    return m_status->text();
}

QString ProfileForm::checkText() const
{
    return m_checkText ? m_checkText->text() : QString();
}
