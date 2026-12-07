#include "ProfileForm.h"

#include "KeepUpEditor.h"

#include "ServiceText.h"
#include "SettingsStore.h"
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

const QStringList Stacks{u"openvpn"_s, u"forti"_s, u"ipsec"_s, u"cisco"_s};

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
    return stack;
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
        return ProfileForm::tr("The gateway's port; 443 when empty");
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
    p[u"credential"_s] = before.contains(u"credential"_s)
        ? before[u"credential"_s]
        : QJsonObject{{u"source"_s, u"1password"_s}, {u"vault"_s, u""_s}, {u"item"_s, u""_s}};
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
    // a look at the item may still come back
    ++m_token;
    m_original = {};
    m_baseline = {};
    m_replacing.clear();
    m_drafting = false;
    m_fields.clear();
    m_notes.clear();
    m_markLabels.clear();
    m_marks.clear();
    m_avatar = nullptr;
    m_title = nullptr;
    m_subtitle = nullptr;
    m_stackChoice = nullptr;
    m_primary = nullptr;
    m_browserAgent = nullptr;
    m_check = nullptr;
    m_checkBar = nullptr;
    m_checkText = nullptr;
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
    // a look at another profile's item may still come back
    ++m_token;
    m_fields.clear();
    m_notes.clear();
    m_markLabels.clear();
    m_marks.clear();
    m_stackChoice = nullptr;
    m_browserAgent = nullptr;
    m_keepUp = nullptr;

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

    // ---- where the credentials are
    QGridLayout *op = addSection(u"1Password"_s, tr("Everything a connection needs is read from this item, at once, "
                                                    "each time it connects."));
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

    // ---- what the kind needs besides
    if (m_stack == u"openvpn") {
        QGridLayout *g = addSection(u"OpenVPN"_s);
        Ui::Field *file = addField(g, u"ovpn_file"_s, tr("Configuration"), tr("The one in the item's ovpn_file field"),
                                   tr("A file here wins over the item's."), true);
        auto *choose = new Ui::Button(tr("Choose…"));
        choose->setGlyph(Icons::Name::Folder);
        connect(choose, &QPushButton::clicked, this, &ProfileForm::chooseOvpn);
        const int row = g->indexOf(file);
        int r = 0, c = 0, rs = 0, cs = 0;
        g->getItemPosition(row, &r, &c, &rs, &cs);
        g->addWidget(choose, r, 2);
    } else if (m_stack == u"ipsec") {
        QGridLayout *g = addSection(u"IPsec"_s, tr("IKEv1 with a pre-shared key and XAuth, as strongSwan writes "
                                                  "the proposals."));
        addField(g, u"ike"_s, tr("IKE proposals"), u"aes256-sha256-modp2048"_s, {}, true);
        addField(g, u"esp"_s, tr("ESP proposals"), u"aes256-sha256"_s, {}, true);
    } else if (m_stack == u"cisco") {
        const QJsonObject defaults = m_data[u"defaults"_s].toObject();
        QGridLayout *g = addSection(u"Cisco Secure Access"_s, tr("Signs in through a browser window, which "
                                                                 "TunnelDeck fills in with the item's account."));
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
    addItemFields(m_data[u"fields"_s].toObject()[m_stack].toArray());
    m_formLayout->addStretch(1);

    // ---- what it holds now
    m_fields[u"name"_s]->setText(profile[u"name"_s].toString());
    const QJsonObject cred = profile[u"credential"_s].toObject();
    m_fields[u"vault"_s]->setText(cred[u"vault"_s].toString());
    m_fields[u"item"_s]->setText(cred[u"item"_s].toString());
    m_fields[u"account"_s]->setText(cred[u"account"_s].toString());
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

    QJsonObject cred = p[u"credential"_s].toObject();
    cred[u"source"_s] = u"1password"_s;
    cred[u"vault"_s] = text(u"vault"_s);
    cred[u"item"_s] = text(u"item"_s);
    if (text(u"account"_s).isEmpty())
        cred.remove(u"account"_s);
    else
        cred[u"account"_s] = text(u"account"_s);
    p[u"credential"_s] = cred;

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
        if (text(u"ovpn_file"_s).isEmpty())
            p.remove(u"ovpn_file"_s);
        else
            p[u"ovpn_file"_s] = text(u"ovpn_file"_s);
    } else if (m_stack == u"ipsec") {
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
    return m_form && draft() != m_baseline;
}

void ProfileForm::edited()
{
    const bool dirty = isDirty();
    m_save->setText(m_drafting ? tr("Add") : tr("Save"));
    m_save->setEnabled(m_drafting || dirty);
    m_discard->setText(m_drafting ? tr("Cancel") : tr("Discard Changes"));
    m_discard->setEnabled(m_drafting || dirty);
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
    if (!m_form || (!m_drafting && !isDirty()))
        return true;
    clearProblems();
    const QJsonObject result = m_store->putProfile(draft(), m_replacing);
    if (!result[u"ok"_s].toBool()) {
        refuse(result[u"field"_s].toString(), result[u"error"_s].toString());
        return false;
    }
    const QString id = result[u"id"_s].toString();
    // what the library made of it: tidied, with its id
    const QJsonObject fresh = m_store->load();
    if (fresh[u"ok"_s].toBool()) {
        m_data = fresh;
        m_profiles = fresh[u"profiles"_s].toArray();
    }
    m_drafting = false;
    showProfile(id);
    setStatus(tr("Saved."), int(Tone::Up));
    m_fade.start();
    emit saved(id);
    return true;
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
    box.setInformativeText(tr("Its item stays in 1Password."));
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

    const QString title = result[u"title"_s].toString();
    const QString problem = result[u"problem"_s].toString();
    if (!problem.isEmpty()) {
        m_checkText->setTone(Tone::Failed);
        m_checkText->setText(tr("%1 was read, but it would not connect: %2")
                                 .arg(title, ServiceText::translate(problem)));
        return;
    }
    const int routes = result[u"routes"_s].toInt();
    QStringList facts;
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

void ProfileForm::refuse(const QString &field, const QString &error)
{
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
