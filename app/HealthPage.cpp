#include "HealthPage.h"

#include "Describe.h"
#include "ServiceText.h"
#include "ui/Widgets.h"

#include <QCoreApplication>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QMessageBox>
#include <QScrollArea>
#include <QTimer>
#include <QVBoxLayout>

using namespace Qt::StringLiterals;
using Theme::Tone;

namespace {

Tone serviceTone(const ServiceState &s)
{
    switch (s.kind) {
    case ServiceState::Kind::Running:
        return Tone::Up;
    case ServiceState::Kind::Outdated:
    case ServiceState::Kind::Unauthorized:
    case ServiceState::Kind::Replaced:
        return Tone::Warning;
    case ServiceState::Kind::NotRunning:
    case ServiceState::Kind::Failed:
        break;
    }
    return Tone::Failed;
}

// An icon that follows the theme.
class Glyph : public QLabel
{
public:
    Glyph(Icons::Name name, Tone tone)
        : m_name(name)
        , m_tone(tone)
    {
        setFixedSize(18, 18);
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

    Icons::Name m_name;
    Tone m_tone;
};

} // namespace

HealthPage::HealthPage(QWidget *parent)
    : QWidget(parent)
{
    auto *title = new Ui::Text(tr("Diagnostics"), 1.65, QFont::Bold);
    auto *intro = new Ui::Text(tr("The service, the programs the connections run, and anything that is not as it "
                                  "should be."),
                               1.0, QFont::Normal, Ui::Text::Ink::Secondary);
    intro->setWordWrap(true);

    // ---- the service
    auto *service = new Ui::Card;
    service->setRadius(12);
    m_serviceDot = new Ui::Dot;
    m_service = new Ui::Text;
    m_service->setWordWrap(true);
    m_service->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_version = new Ui::Text(tr("TunnelDeck %1").arg(QCoreApplication::applicationVersion()), 0.88, QFont::Normal,
                             Ui::Text::Ink::Faint);
    m_version->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_install = new Ui::Button({}, Ui::Button::Kind::Primary);
    m_install->hide();
    connect(m_install, &QPushButton::clicked, this, &HealthPage::installRequested);
    auto *serviceWords = new QVBoxLayout;
    serviceWords->setSpacing(2);
    serviceWords->addWidget(m_service);
    serviceWords->addWidget(m_version);
    auto *serviceLayout = new QHBoxLayout(service);
    serviceLayout->setContentsMargins(16, 14, 16, 14);
    serviceLayout->setSpacing(10);
    serviceLayout->addWidget(new Glyph(Icons::Name::Server, Tone::Idle), 0, Qt::AlignTop);
    serviceLayout->addLayout(serviceWords, 1);
    serviceLayout->addWidget(m_serviceDot);
    serviceLayout->addWidget(m_install);

    // ---- what is not as it should be
    m_allClear = new Ui::Card;
    m_allClear->setToneFill(Tone::Up);
    auto *clear = new QHBoxLayout(m_allClear);
    clear->setContentsMargins(16, 14, 16, 14);
    clear->setSpacing(10);
    clear->addWidget(new Glyph(Icons::Name::Check, Tone::Up));
    auto *clearWords = new Ui::Text(tr("All clear: nothing left behind by old tunnels, and everything could be read."));
    clearWords->setWordWrap(true);
    clear->addWidget(clearWords, 1);
    auto *items = new QWidget;
    m_items = new QVBoxLayout(items);
    m_items->setContentsMargins(0, 0, 0, 0);
    m_items->setSpacing(8);

    // ---- what TunnelDeck may take away of it
    m_cleanBar = new Ui::Card;
    m_cleanBar->hide();
    m_cleanWords = new Ui::Text({}, 0.95);
    m_cleanWords->setWordWrap(true);
    m_clean = new Ui::Button(tr("Clean Up…"));
    connect(m_clean, &QPushButton::clicked, this, &HealthPage::askToClean);
    auto *cleanRow = new QHBoxLayout(m_cleanBar);
    cleanRow->setContentsMargins(14, 11, 14, 11);
    cleanRow->setSpacing(10);
    cleanRow->addWidget(new Glyph(Icons::Name::Wrench, Tone::Idle), 0, Qt::AlignVCenter);
    cleanRow->addWidget(m_cleanWords, 1);
    cleanRow->addWidget(m_clean, 0, Qt::AlignVCenter);
    m_cleanNote = new Ui::Text({}, 0.92);
    m_cleanNote->setWordWrap(true);
    m_cleanNote->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_cleanNote->hide();
    m_cleanNoteTimer = new QTimer(this);
    m_cleanNoteTimer->setSingleShot(true);
    m_cleanNoteTimer->setInterval(60'000);
    connect(m_cleanNoteTimer, &QTimer::timeout, m_cleanNote, &QWidget::hide);

    // ---- the programs
    m_toolsRefresh = new Ui::Button(tr("Look Again"));
    m_toolsRefresh->setGlyph(Icons::Name::Refresh);
    connect(m_toolsRefresh, &QPushButton::clicked, this, [this] {
        m_toolsRefresh->setEnabled(false);
        emit toolsRequested();
    });
    auto *toolsHead = new QHBoxLayout;
    toolsHead->addWidget(new Ui::Text(tr("Tools"), 1.15, QFont::DemiBold), 1);
    toolsHead->addWidget(m_toolsRefresh);
#ifdef Q_OS_MACOS
    const QString lookIn =
        tr("The programs the connections run. TunnelDeck looks for them where Homebrew and the system put them.");
#else
    const QString lookIn = tr("The programs the connections run. TunnelDeck looks for them where the system puts them.");
#endif
    auto *toolsIntro = new Ui::Text(lookIn, 0.95, QFont::Normal, Ui::Text::Ink::Secondary);
    toolsIntro->setWordWrap(true);
    auto *tools = new QWidget;
    m_tools = new QVBoxLayout(tools);
    m_tools->setContentsMargins(0, 0, 0, 0);
    m_tools->setSpacing(8);
    m_tools->addWidget(new Ui::Text(tr("Looking…"), 1.0, QFont::Normal, Ui::Text::Ink::Faint));
#ifdef Q_OS_MACOS
    // the distributions' programs belong to root already
    auto *toolsNote = new Ui::Text(tr("The service runs copies of its own of these programs, made when it was "
                                      "installed, which only root can change: updating them with Homebrew changes "
                                      "nothing for it until you use Install Again above."),
                                   0.9, QFont::Normal, Ui::Text::Ink::Faint);
    toolsNote->setWordWrap(true);
#endif

    auto *inside = new QWidget;
    auto *layout = new QVBoxLayout(inside);
    layout->setContentsMargins(0, 0, 10, 12);
    layout->setSpacing(12);
    layout->addWidget(title);
    layout->addWidget(intro);
    layout->addSpacing(4);
    layout->addWidget(service);
    layout->addWidget(m_allClear);
    layout->addWidget(items);
    layout->addWidget(m_cleanBar);
    layout->addWidget(m_cleanNote);
    layout->addSpacing(10);
    layout->addLayout(toolsHead);
    layout->addWidget(toolsIntro);
    layout->addWidget(tools);
#ifdef Q_OS_MACOS
    layout->addWidget(toolsNote);
#endif
    layout->addStretch(1);

    auto *area = new QScrollArea;
    area->setWidget(inside);
    area->setWidgetResizable(true);
    area->setFrameShape(QFrame::NoFrame);
    area->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    area->viewport()->setAutoFillBackground(false);
    // setWidget() had it filled
    inside->setAutoFillBackground(false);
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->addWidget(area);
}

QList<HealthPage::Entry> HealthPage::entriesOf(const AppState &state)
{
    QList<Entry> out;
    for (const QString &problem : state.problems)
        out.append({Tone::Failed, problem});
    for (const Leftover &l : state.leftovers)
        out.append({l.blocking ? Tone::Warning : Tone::Idle, l.text, l.removable, true});
    for (const ConnectionRow &row : state.profiles) {
        for (const QString &w : row.warnings)
            out.append({Tone::Again, tr("%1: %2", "connection: warning").arg(row.name, w)});
    }
    return out;
}

QList<std::pair<Tone, QString>> HealthPage::itemsOf(const AppState &state)
{
    QList<std::pair<Tone, QString>> out;
    for (const Entry &e : entriesOf(state))
        out.append({e.tone, e.text});
    return out;
}

void HealthPage::setState(const AppState &state)
{
    m_service->setTextIfChanged(Describe::service(state.service));
    m_serviceDot->set(serviceTone(state.service));
    const auto kind = state.service.kind;
    const bool missing = kind == ServiceState::Kind::NotRunning;
    m_reopen = kind == ServiceState::Kind::Replaced;
    m_needsInstall = missing || kind == ServiceState::Kind::Outdated || kind == ServiceState::Kind::Unauthorized;
    m_running = kind == ServiceState::Kind::Running;
    m_install->setText(m_reopen ? tr("Open Again")
                       : missing ? tr("Install…")
                       : m_running ? tr("Install Again…")
                                   : tr("Update…"));
    m_install->setKind(m_running ? Ui::Button::Kind::Plain : Ui::Button::Kind::Primary);
    m_install->setToolTip(m_running ? tr("Registers this copy of TunnelDeck and the tools again") : QString());
    setInstallable(m_installable, m_installing);
    fillItems(entriesOf(state));
}

void HealthPage::setFailed()
{
    m_service->setTextIfChanged(tr("The state could not be read"));
    m_serviceDot->set(Tone::Failed);
    m_needsInstall = false;
    m_reopen = false;
    m_running = false;
    m_install->hide();
    fillItems({});
    m_allClear->hide();
}

void HealthPage::setInstallable(bool installable, bool installing)
{
    m_installable = installable;
    m_installing = installing;
    m_install->setVisible(m_reopen || ((m_needsInstall || m_running) && installable));
    m_install->setEnabled(!installing);
}

void HealthPage::fillItems(const QList<Entry> &entries)
{
    m_allClear->setVisible(entries.isEmpty());
    const auto same = [](const Entry &a, const Entry &b) {
        return a.tone == b.tone && a.text == b.text && a.removable == b.removable;
    };
    if (std::equal(entries.begin(), entries.end(), m_entries.begin(), m_entries.end(), same))
        return;
    m_entries = entries;
    m_shown.clear();
    Ui::clear(m_items);
    int removable = 0;
    for (const Entry &e : entries) {
        m_shown.append({e.tone, e.text});
        auto *card = new Ui::Card;
        card->setToneFill(e.tone == Tone::Idle ? std::nullopt : std::optional(e.tone));
        auto *words = new Ui::Text(e.text);
        words->setWordWrap(true);
        words->setTextInteractionFlags(Qt::TextSelectableByMouse);
        auto *text = new QVBoxLayout;
        text->setSpacing(2);
        text->addWidget(words);
        if (e.removable) {
            ++removable;
            text->addWidget(new Ui::Text(tr("TunnelDeck can remove it."), 0.88, QFont::Normal, Ui::Text::Ink::Faint));
        }
        auto *row = new QHBoxLayout(card);
        row->setContentsMargins(14, 11, 14, 11);
        row->setSpacing(10);
        row->addWidget(new Glyph(e.tone == Tone::Idle ? Icons::Name::Info : Icons::Name::Warning, e.tone), 0,
                       Qt::AlignTop);
        row->addLayout(text, 1);
        m_items->addWidget(card);
    }
    const qsizetype leftovers = std::count_if(entries.begin(), entries.end(), [](const Entry &e) {
        return e.leftover;
    });
    m_cleanBar->setVisible(removable > 0);
    m_cleanWords->setTextIfChanged(
        removable == leftovers ? tr("TunnelDeck can remove %n of these.", nullptr, removable)
                               : tr("TunnelDeck can remove %n of these. The others are not its own: they stay.",
                                    nullptr, removable));
}

void HealthPage::askToClean()
{
    QStringList list;
    for (const Entry &e : std::as_const(m_entries)) {
        if (e.removable)
            list.append(u"• "_s + e.text);
    }
    if (list.isEmpty())
        return;
    QMessageBox box(QMessageBox::Question, window()->windowTitle(), tr("Remove what dead sessions left behind?"),
                    QMessageBox::Cancel, this);
    box.setTextFormat(Qt::PlainText);
    box.setInformativeText(list.join(u'\n') + u"\n\n"_s
                           + tr("Nothing that a connection still up uses is touched."));
    QPushButton *remove = box.addButton(tr("Remove"), QMessageBox::DestructiveRole);
    box.setDefaultButton(remove);
    // a sheet on the window
    box.setWindowModality(Qt::WindowModal);
    box.exec();
    if (box.clickedButton() != remove)
        return;
    m_clean->setEnabled(false);
    m_cleanNote->hide();
    emit cleanRequested();
}

void HealthPage::setCleaned(const QJsonObject &result)
{
    m_clean->setEnabled(true);
    QStringList removed;
    QStringList failed;
    for (const QJsonValue v : result[u"removed"_s].toArray())
        removed.append(ServiceText::translate(v.toString()));
    for (const QJsonValue v : result[u"failed"_s].toArray())
        failed.append(ServiceText::translate(v.toString()));
    if (!result[u"ok"_s].toBool())
        failed.append(ServiceText::translate(result[u"error"_s].toString()));
    QStringList lines;
    if (!removed.isEmpty())
        lines.append(tr("Removed: %1.").arg(removed.join(u"; "_s)));
    if (!failed.isEmpty())
        lines.append(tr("Not removed: %1.").arg(failed.join(u"; "_s)));
    if (lines.isEmpty())
        lines.append(tr("Nothing was left to remove."));
    m_cleanNote->setTone(failed.isEmpty() ? Tone::Up : Tone::Failed);
    m_cleanNote->setText(lines.join(u'\n'));
    m_cleanNote->show();
    m_cleanNoteTimer->start();
}

QString HealthPage::cleanNote() const
{
    return m_cleanNote->isHidden() ? QString() : m_cleanNote->text();
}

void HealthPage::setTools(const QJsonObject &result, const QJsonArray &profiles, bool onePassword)
{
    m_toolsRead = true;
    m_toolsRefresh->setEnabled(true);
    Ui::clear(m_tools);
    if (!result[u"ok"_s].toBool()) {
        auto *words = new Ui::Text(ServiceText::translate(result[u"error"_s].toString()));
        words->setTone(Tone::Failed);
        words->setWordWrap(true);
        m_tools->addWidget(words);
        return;
    }
    // how many profiles each kind has, to tell what is missing from what is
    // not used; op only for those that read a 1Password item, while it is on
    QHash<QString, int> uses;
    int items = 0;
    for (const QJsonValue &p : profiles) {
        ++uses[p[u"stack"_s].toString()];
        if (p[u"credential"_s][u"source"_s].toString() == u"1password")
            ++items;
    }
    for (const QJsonValue &v : result[u"tools"_s].toArray()) {
        const QString name = v[u"name"_s].toString();
        const QJsonArray stacks = v[u"stacks"_s].toArray();
        const QString stack = stacks.size() == 1 ? stacks[0].toString() : QString();
        int used = 0;
        for (const QJsonValue &s : stacks)
            used += uses.value(s.toString());
        const QString path = v[u"path"_s].toString();
        const QString version = v[u"version"_s].toString();
        const int needed = name == u"op" ? (onePassword ? items : 0) : used;
        QString purpose;
        if (name == u"op")
            purpose = tr("Reads the credentials from 1Password");
        else if (stack == u"openvpn")
            purpose = tr("Runs the OpenVPN connections");
        else if (stack == u"ipsec")
            purpose = tr("Runs the IPsec connections (strongSwan)");
        else if (name == u"openconnect")
            purpose = tr("Runs the FortiGate SSL and Cisco Secure Access connections");
        else if (stack == u"sonicwall")
            purpose = tr("Makes the link of the SonicWall SSL VPN connections");

        const bool missing = path.isEmpty();
        const Tone tone = !missing ? Tone::Up : (needed > 0 ? Tone::Warning : Tone::Idle);
        auto *card = new Ui::Card;
        card->setRadius(12);
        if (missing && needed > 0)
            card->setToneFill(Tone::Warning);
        auto *title = new QHBoxLayout;
        title->setSpacing(8);
        auto *code = new Ui::Text(name);
        code->setFont(Theme::mono(1.0, QFont::DemiBold));
        title->addWidget(code);
        title->addWidget(new Ui::Text(purpose, 0.95, QFont::Normal, Ui::Text::Ink::Secondary), 1);
        auto *words = new QVBoxLayout;
        words->setSpacing(3);
        words->addLayout(title);
        if (missing) {
            auto *what = new Ui::Text(needed > 0 ? tr("Not found, and %n connection(s) need it.", nullptr, needed)
                                                 : tr("Not found; no connection needs it."),
                                      0.92);
            if (needed > 0)
                what->setTone(Tone::Warning);
            else
                what->setInk(Ui::Text::Ink::Faint);
            words->addWidget(what);
        } else {
            auto *where = new Ui::Text(path, 0.9, QFont::Normal, Ui::Text::Ink::Secondary);
            where->setFont(Theme::mono(0.9));
            where->setTextInteractionFlags(Qt::TextSelectableByMouse);
            words->addWidget(where);
            if (!version.isEmpty()) {
                auto *ver = new Ui::Text(version, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
                ver->setWordWrap(true);
                words->addWidget(ver);
            }
        }
        // what the service runs in its place
        const QJsonObject service = v[u"service"_s].toObject();
        if (!service.isEmpty()) {
            const QString runs = service[u"version"_s].toString();
            const bool copy = service[u"copy"_s].toBool();
            QString said = copy ? (runs.isEmpty() ? tr("The service runs a copy of its own.")
                                                  : tr("The service runs a copy of its own, version %1.").arg(runs))
                                : tr("The service runs this file, checked against changes.");
            const bool behind = !missing && !service[u"current"_s].toBool();
            if (behind)
                said += u' ' + tr("Homebrew has another one now: Install Again above to use it.");
            auto *runsWords = new Ui::Text(said, 0.88, QFont::Normal, Ui::Text::Ink::Secondary);
            runsWords->setWordWrap(true);
            if (behind)
                runsWords->setTone(Tone::Warning);
            words->addWidget(runsWords);
        }
        auto *row = new QHBoxLayout(card);
        row->setContentsMargins(14, 11, 14, 11);
        row->setSpacing(10);
        row->addWidget(new Glyph(missing ? Icons::Name::Warning : Icons::Name::Check, tone), 0, Qt::AlignTop);
        row->addLayout(words, 1);
        m_tools->addWidget(card);
    }
}

void HealthPage::readingTools()
{
    m_toolsRefresh->setEnabled(false);
}
