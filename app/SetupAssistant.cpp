#include "SetupAssistant.h"

#include "ServiceText.h"
#include "SettingsStore.h"
#include "VaultPrompt.h"
#include "ui/Widgets.h"

#include <QClipboard>
#include <QDir>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFile>
#include <QFileDialog>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMimeData>
#include <QProcess>
#include <QRegularExpression>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QUrl>
#include <QVBoxLayout>

using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

// a configuration, by its name: what else it is the library says
bool looksLikeConfiguration(const QString &path)
{
    return path.endsWith(u".ovpn", Qt::CaseInsensitive) || path.endsWith(u".conf", Qt::CaseInsensitive);
}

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
    if (kind == u"forti")
        return u"openfortivpn"_s;
    if (kind == u"cisco")
        return u"openconnect"_s;
    if (kind == u"ipsec")
        return u"strongswan"_s;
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
    connect(m_store, &SettingsStore::secretsSaved, this, &SetupAssistant::secretsSaved);

    m_title = new Ui::Text({}, 1.7, QFont::Bold);
    m_title->setWordWrap(true);
    m_subtitle = new Ui::Text({}, 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    m_subtitle->setWordWrap(true);

    // ---- how the VPN came
    auto *start = new QWidget;
    auto *startLayout = new QVBoxLayout(start);
    startLayout->setContentsMargins(0, 0, 0, 0);
    startLayout->setSpacing(10);
    auto *drop = new Ui::Card;
    drop->setRadius(14);
    auto *dropLayout = new QVBoxLayout(drop);
    dropLayout->setContentsMargins(24, 22, 24, 22);
    dropLayout->setSpacing(8);
    auto *dropTitle = new Ui::Text(tr("I have a configuration file"), 1.15, QFont::DemiBold);
    auto *dropText = new Ui::Text(tr("Drop it here. It usually ends in .ovpn and came by e-mail or from a download "
                                     "page."),
                                  1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    dropText->setWordWrap(true);
    auto *choose = new Ui::Button(tr("Choose File…"), Ui::Button::Kind::Tinted);
    connect(choose, &QPushButton::clicked, this, &SetupAssistant::chooseFile);
    m_kinds[u"openvpn"_s] = choose;
    dropLayout->addWidget(dropTitle);
    dropLayout->addWidget(dropText);
    dropLayout->addWidget(choose, 0, Qt::AlignLeft);
    startLayout->addWidget(drop);

    auto *given = new Ui::Card;
    given->setRadius(14);
    auto *givenLayout = new QVBoxLayout(given);
    givenLayout->setContentsMargins(24, 22, 24, 22);
    givenLayout->setSpacing(8);
    auto *givenTitle = new Ui::Text(tr("I have an address, a user name and a password"), 1.15, QFont::DemiBold);
    auto *givenText = new Ui::Text(tr("Pick the program you were told to install. TunnelDeck takes its place."), 1.0,
                                   QFont::Normal, Ui::Text::Ink::Secondary);
    givenText->setWordWrap(true);
    givenLayout->addWidget(givenTitle);
    givenLayout->addWidget(givenText);
    auto *kinds = new QHBoxLayout;
    kinds->setSpacing(8);
    const QList<std::pair<QString, QString>> names{
        {u"forti"_s, u"FortiClient"_s},
        {u"cisco"_s, u"Cisco Secure Client"_s},
        {u"ipsec"_s, u"IPsec"_s},
    };
    for (const auto &[kind, label] : names) {
        auto *button = new Ui::Button(label, Ui::Button::Kind::Tinted);
        connect(button, &QPushButton::clicked, this, [this, kind = kind] { this->choose(kind); });
        m_kinds[kind] = button;
        kinds->addWidget(button);
    }
    kinds->addStretch(1);
    givenLayout->addLayout(kinds);
    startLayout->addWidget(given);
    m_manual = new Ui::Button(tr("Set Up Manually…"), Ui::Button::Kind::Link);
    m_manual->setToolTip(tr("Every field, for someone who knows the networks and the proposals"));
    connect(m_manual, &QPushButton::clicked, this, &SetupAssistant::manualRequested);
    startLayout->addWidget(m_manual, 0, Qt::AlignLeft);
    startLayout->addStretch(1);

    // ---- the least it needs
    m_details = new QWidget;
    m_detailsLayout = new QVBoxLayout(m_details);
    m_detailsLayout->setContentsMargins(0, 0, 0, 0);
    m_detailsLayout->setSpacing(6);

    // ---- what goes through it
    auto *trafficPage = new QWidget;
    auto *trafficLayout = new QVBoxLayout(trafficPage);
    trafficLayout->setContentsMargins(0, 0, 0, 0);
    trafficLayout->setSpacing(10);
    m_traffic = new Ui::Segmented({tr("Automatic"), tr("Everything"), tr("Only Some Networks")});
    m_traffic->setAccessibleDescription(tr("What goes through the VPN"));
    m_trafficText = new Ui::Text({}, 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    m_trafficText->setWordWrap(true);
    m_routes = new Ui::Field(u"10.1.0.0/16, 192.168.20.0/24"_s);
    m_routes->setMono(true);
    m_routes->edit()->setAccessibleName(tr("Networks"));
    connect(m_routes->edit(), &QLineEdit::returnPressed, this, &SetupAssistant::next);
    connect(m_traffic, &Ui::Segmented::currentChanged, this, [this](int index) {
        m_trafficText->setText(
            index == 0   ? tr("What the server says: most often only the company's own addresses, and the rest of "
                              "what you do stays on your network. Right for almost everyone.")
            : index == 1 ? tr("All you do on the internet goes through the VPN while it is connected, as when a "
                              "company wants to see or protect everything.")
                         : tr("Only the networks you list, whatever the server says. For someone who was given "
                              "the list."));
        m_routes->setVisible(index == 2);
    });
    trafficLayout->addWidget(m_traffic, 0, Qt::AlignLeft);
    trafficLayout->addWidget(m_trafficText);
    trafficLayout->addWidget(m_routes);
    trafficLayout->addStretch(1);

    // ---- the program this computer lacks
    auto *prepare = new QWidget;
    auto *prepareLayout = new QVBoxLayout(prepare);
    prepareLayout->setContentsMargins(0, 0, 0, 0);
    prepareLayout->setSpacing(10);
    m_prepareText = new Ui::Text({}, 1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    m_prepareText->setWordWrap(true);
    m_command = new Ui::Text;
    m_command->setFont(Theme::mono(0.95));
    m_command->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_command->setWordWrap(true);
    m_terminal = new Ui::Button(tr("Install in Terminal…"), Ui::Button::Kind::Primary);
    connect(m_terminal, &QPushButton::clicked, this, &SetupAssistant::openTerminal);
    auto *copy = new Ui::Button(tr("Copy the Command"));
    connect(copy, &QPushButton::clicked, this, [this] { QGuiApplication::clipboard()->setText(m_command->text()); });
    m_again = new Ui::Button(tr("Check Again"), Ui::Button::Kind::Tinted);
    connect(m_again, &QPushButton::clicked, this, [this] {
        m_waitingTools = true;
        m_store->readTools();
    });
    m_anyway = new Ui::Button(tr("Add It Anyway"), Ui::Button::Kind::Link);
    m_anyway->setToolTip(tr("The connection is saved, and connects once the program is there"));
    connect(m_anyway, &QPushButton::clicked, this, &SetupAssistant::save);
    auto *prepareButtons = new QHBoxLayout;
    prepareButtons->setSpacing(8);
#ifdef Q_OS_MACOS
    prepareButtons->addWidget(m_terminal);
#else
    m_terminal->hide();
#endif
    prepareButtons->addWidget(copy);
    prepareButtons->addWidget(m_again);
    prepareButtons->addStretch(1);
    prepareLayout->addWidget(m_prepareText);
    prepareLayout->addWidget(m_command);
    prepareLayout->addLayout(prepareButtons);
    prepareLayout->addWidget(m_anyway, 0, Qt::AlignLeft);
    prepareLayout->addStretch(1);

    m_pages = new QStackedWidget;
    m_pages->addWidget(start);
    m_pages->addWidget(m_details);
    m_pages->addWidget(trafficPage);
    m_pages->addWidget(prepare);

    m_note = new Ui::Text({}, 0.95, QFont::Normal, Ui::Text::Ink::Faint);
    m_note->setWordWrap(true);
    m_problem = new Ui::Text({}, 0.95);
    m_problem->setTone(Tone::Failed);
    m_problem->setWordWrap(true);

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
    footer->setSpacing(8);
    footer->addWidget(m_cancel);
    footer->addStretch(1);
    footer->addWidget(m_back);
    footer->addWidget(m_continue);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(10);
    layout->addWidget(m_title);
    layout->addWidget(m_subtitle);
    layout->addSpacing(6);
    layout->addWidget(m_pages, 1);
    layout->addWidget(m_note);
    layout->addWidget(m_problem);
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

QString SetupAssistant::note() const
{
    return m_note->text();
}

QString SetupAssistant::problem() const
{
    return m_problem->text();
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
    m_savedId.clear();
    m_waitingTools = false;
    m_wasMissing = false;
    ++m_token;
    m_traffic->setCurrent(0);
    emit m_traffic->currentChanged(0);
    m_routes->setText({});
    go(Step::Start);
}

void SetupAssistant::go(Step step)
{
    m_step = step;
    m_pages->setCurrentIndex(int(step));
    m_problem->setText({});
    m_problem->hide();
    m_note->setText({});
    m_back->setVisible(step != Step::Start);
    m_continue->setVisible(step == Step::Details || step == Step::Traffic);
    m_continue->setEnabled(true);
    m_continue->setText(step == Step::Traffic ? tr("Add") : tr("Continue"));
    switch (step) {
    case Step::Start:
        m_title->setText(tr("How did you get your VPN?"));
        m_subtitle->setText(tr("Whoever takes care of the network gave you one of these two."));
        break;
    case Step::Details:
        m_title->setText(m_kind == u"openvpn" ? tr("Your configuration") : tr("Your account"));
        m_subtitle->setText(m_kind == u"cisco"
                                ? tr("You sign in on your company's page, in a window of TunnelDeck. With the "
                                     "account here, it fills the page in for you.")
                                : tr("As they were given to you. The password is kept in this computer's keychain."));
        break;
    case Step::Traffic:
        m_title->setText(tr("What goes through the VPN?"));
        m_subtitle->setText(tr("You can change it later, in the connection's Configuration."));
        break;
    case Step::Prepare:
        m_title->setText(tr("One more program"));
        m_subtitle->setText(tr("TunnelDeck drives the VPN programs that already exist. This computer lacks the one "
                               "this connection needs."));
        break;
    }
    m_note->setVisible(false);
}

Ui::Field *SetupAssistant::addField(const QString &name, const QString &label, const QString &placeholder,
                                    const QString &hint, bool secret)
{
    auto *words = new Ui::Text(label, 0.95, QFont::DemiBold);
    auto *field = new Ui::Field(placeholder);
    field->edit()->setAccessibleName(label);
    if (secret) {
        field->edit()->setEchoMode(QLineEdit::Password);
        field->edit()->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
    }
    connect(field->edit(), &QLineEdit::returnPressed, this, &SetupAssistant::next);
    connect(field, &Ui::Field::textEdited, this, [this, field] {
        field->setProblem(false);
        m_problem->hide();
    });
    m_detailsLayout->addSpacing(6);
    m_detailsLayout->addWidget(words);
    m_detailsLayout->addWidget(field);
    if (!hint.isEmpty()) {
        auto *note = new Ui::Text(hint, 0.9, QFont::Normal, Ui::Text::Ink::Faint);
        note->setWordWrap(true);
        m_detailsLayout->addWidget(note);
    }
    m_fields[name] = field;
    return field;
}

void SetupAssistant::buildDetails()
{
    m_fields.clear();
    while (QLayoutItem *item = m_detailsLayout->takeAt(0)) {
        delete item->widget();
        delete item;
    }
    addField(u"name"_s, tr("Name"), tr("Work"), tr("What you want to call it."));
    if (m_kind == u"openvpn") {
        m_fields[u"name"_s]->setText(m_inspected[u"name"_s].toString());
        if (m_inspected[u"needs_auth"_s].toBool()) {
            addField(u"username"_s, tr("User name"), {});
            addField(u"password"_s, tr("Password"), {}, {}, true);
        }
    } else if (m_kind == u"forti") {
        addField(u"address"_s, tr("Address"), u"vpn.example.com"_s,
                 tr("The server's, as it was given to you. A port goes after a colon: vpn.example.com:10443."));
        addField(u"username"_s, tr("User name"), {});
        addField(u"password"_s, tr("Password"), {}, {}, true);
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
    m_detailsLayout->addStretch(1);
    if (Ui::Field *first = m_fields.value(m_kind == u"openvpn" ? u"username"_s : u"address"_s))
        first->edit()->setFocus();
}

void SetupAssistant::choose(const QString &kind)
{
    m_kind = kind;
    m_file.clear();
    m_inspected = {};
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
    m_kind = u"openvpn"_s;
    m_file = path;
    m_inspected = found;
    buildDetails();
    go(Step::Details);
    if (!found[u"ok"_s].toBool()) {
        fail(tr("This file could not be read: %1").arg(ServiceText::translate(found[u"error"_s].toString())));
        m_continue->setEnabled(false);
        return;
    }
    QStringList facts;
    if (const QString server = found[u"server"_s].toString(); !server.isEmpty())
        facts.append(tr("It connects to %1.").arg(server));
    if (const QJsonArray embedded = found[u"embedded"_s].toArray(); !embedded.isEmpty())
        facts.append(tr("%n file(s) that came with it were taken in too.", nullptr, int(embedded.size())));
    if (found[u"has_credentials"_s].toBool())
        facts.append(tr("The user name and password written in it are not used: type them here."));
    m_note->setText(facts.join(u' '));
    m_note->setVisible(!facts.isEmpty());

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

void SetupAssistant::fail(const QString &text)
{
    m_problem->setText(text);
    m_problem->show();
}

bool SetupAssistant::checkDetails()
{
    const auto refuse = [this](const QString &field, const QString &why) {
        if (Ui::Field *f = m_fields.value(field)) {
            f->setProblem(true);
            f->edit()->setFocus();
        }
        fail(why);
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
    const bool asksUser = m_fields.contains(u"username"_s);
    if (asksUser && text(u"username"_s).isEmpty())
        return refuse(u"username"_s,
                      m_kind == u"cisco" ? tr("The account is needed.") : tr("The user name is needed."));
    if (m_kind != u"cisco" && m_fields.contains(u"password"_s) && m_fields[u"password"_s]->text().isEmpty())
        return refuse(u"password"_s, tr("The password is needed."));
    if (m_kind == u"ipsec" && m_fields[u"psk"_s]->text().isEmpty())
        return refuse(u"psk"_s, tr("The shared key is needed."));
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
        if (m_traffic->current() == 2 && m_routes->text().trimmed().isEmpty()) {
            m_routes->setProblem(true);
            fail(tr("List at least one network, such as 10.1.0.0/16."));
            return;
        }
        // before saving: whether this computer can run it
        m_continue->setEnabled(false);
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
    case Step::Traffic: {
        go(Step::Details);
        break;
    }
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
    bool known = false, found = false;
    for (const QJsonValue &v : result[u"tools"_s].toArray()) {
        if (v[u"stack"_s].toString() == m_kind && v[u"name"_s].toString() != u"op") {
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
    const bool again = m_step == Step::Prepare;
    go(Step::Prepare);
    const QString program = package(m_kind);
#ifdef Q_OS_MACOS
    m_prepareText->setText(tr("It is called %1, and it is free. The button opens the Terminal with the command that "
                              "installs it (and Homebrew, which brings it, if you do not have it). It asks for your "
                              "password there. When it says it is done, come back and check again.")
                               .arg(program));
    m_command->setText(u"brew install %1"_s.arg(program));
#else
    m_prepareText->setText(tr("It is called %1, and it is free. Install it with your system's package manager, then "
                              "check again.")
                               .arg(program));
    m_command->setText(program);
#endif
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
#endif
}

QJsonObject SetupAssistant::profile() const
{
    QJsonObject fields;
    QJsonObject p{{u"name"_s, text(u"name"_s)}, {u"stack"_s, m_kind}};
    const QString address = text(u"address"_s);
    if (m_kind == u"forti") {
        // a port after the last colon; an IPv6 address has more than one
        const bool port = address.count(u':') == 1;
        fields[u"host"_s] = port ? address.section(u':', 0, 0) : address;
        if (port)
            fields[u"port"_s] = address.section(u':', 1);
    } else if (m_kind == u"ipsec") {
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
        fields[u"routes"_s] = m_routes->text().trimmed();
        break;
    }
    QJsonObject credential{{u"source"_s, u"local"_s}};
    if (!fields.isEmpty())
        credential[u"fields"_s] = fields;
    p[u"credential"_s] = credential;
    return p;
}

void SetupAssistant::save()
{
    QJsonObject p = profile();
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
    QJsonObject secrets;
    for (const QString &name : {u"password"_s, u"psk"_s}) {
        Ui::Field *f = m_fields.value(name);
        if (f && !f->text().isEmpty())
            secrets[name] = f->text();
    }
    if (secrets.isEmpty()) {
        const QString id = m_savedId;
        const bool now = !m_wasMissing;
        restart();
        emit finished(id, now);
        return;
    }
    m_store->putSecrets(++m_token, m_savedId, secrets);
}

void SetupAssistant::secretsSaved(int token, const QJsonObject &result)
{
    if (token != m_token || m_savedId.isEmpty())
        return;
    const QString id = m_savedId;
    if (!result[u"ok"_s].toBool()) {
        const QString error = result[u"error"_s].toString();
        const ServiceText::Vault vault = ServiceText::vault(error);
        if (vault != ServiceText::Vault::Fine) {
            const bool missing = vault == ServiceText::Vault::Missing;
            const auto mode = missing ? VaultPrompt::Mode::Create : VaultPrompt::Mode::Unlock;
            if (VaultPrompt::ask(m_store, mode, window())) {
                QJsonObject secrets;
                for (const QString &name : {u"password"_s, u"psk"_s}) {
                    Ui::Field *f = m_fields.value(name);
                    if (f && !f->text().isEmpty())
                        secrets[name] = f->text();
                }
                m_store->putSecrets(++m_token, id, secrets);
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
    if (!configurationIn(event->mimeData()).isEmpty())
        event->acceptProposedAction();
}

void SetupAssistant::dropEvent(QDropEvent *event)
{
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
