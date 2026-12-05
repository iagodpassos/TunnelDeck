#include "HealthPage.h"

#include "Describe.h"
#include "ui/Widgets.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QScrollArea>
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
    auto *title = new Ui::Text(tr("Health"), 1.65, QFont::Bold);
    auto *intro = new Ui::Text(tr("The service, and anything that is not as it should be."), 1.0, QFont::Normal,
                               Ui::Text::Ink::Secondary);

    auto *service = new Ui::Card;
    m_serviceDot = new Ui::Dot;
    m_service = new Ui::Text;
    m_service->setWordWrap(true);
    m_service->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_install = new Ui::Button({}, Ui::Button::Kind::Primary);
    m_install->hide();
    connect(m_install, &QPushButton::clicked, this, &HealthPage::installRequested);
    auto *serviceLayout = new QHBoxLayout(service);
    serviceLayout->setContentsMargins(16, 14, 16, 14);
    serviceLayout->setSpacing(10);
    serviceLayout->addWidget(new Glyph(Icons::Name::Server, Tone::Idle));
    serviceLayout->addWidget(m_service, 1);
    serviceLayout->addWidget(m_serviceDot);
    serviceLayout->addWidget(m_install);

    m_allClear = new Ui::Card;
    m_allClear->setToneFill(Tone::Up);
    auto *clear = new QHBoxLayout(m_allClear);
    clear->setContentsMargins(16, 14, 16, 14);
    clear->setSpacing(10);
    clear->addWidget(new Glyph(Icons::Name::Check, Tone::Up));
    clear->addWidget(new Ui::Text(tr("All clear: nothing left behind by old tunnels, and everything could be read.")), 1);

    auto *list = new QWidget;
    m_items = new QVBoxLayout(list);
    m_items->setContentsMargins(0, 0, 0, 0);
    m_items->setSpacing(8);
    auto *area = new QScrollArea;
    area->setWidget(list);
    area->setWidgetResizable(true);
    area->setFrameShape(QFrame::NoFrame);
    area->viewport()->setAutoFillBackground(false);
    list->setAutoFillBackground(false);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(22, 4, 22, 20);
    layout->setSpacing(12);
    layout->addWidget(title);
    layout->addWidget(intro);
    layout->addSpacing(4);
    layout->addWidget(service);
    layout->addWidget(m_allClear);
    layout->addWidget(area, 1);
}

QList<std::pair<Tone, QString>> HealthPage::itemsOf(const AppState &state)
{
    QList<std::pair<Tone, QString>> out;
    for (const QString &problem : state.problems)
        out.append({Tone::Failed, problem});
    for (const Leftover &l : state.leftovers)
        out.append({l.blocking ? Tone::Warning : Tone::Idle, l.text});
    for (const ConnectionRow &row : state.profiles) {
        for (const QString &w : row.warnings)
            out.append({Tone::Again, tr("%1: %2", "connection: warning").arg(row.name, w)});
    }
    return out;
}

void HealthPage::setState(const AppState &state)
{
    m_service->setTextIfChanged(Describe::service(state.service));
    m_serviceDot->set(serviceTone(state.service));
    const auto kind = state.service.kind;
    const bool missing = kind == ServiceState::Kind::NotRunning;
    m_needsInstall = missing || kind == ServiceState::Kind::Outdated || kind == ServiceState::Kind::Unauthorized;
    m_install->setText(missing ? tr("Install…") : tr("Update…"));
    setInstallable(m_installable, m_installing);
    fillItems(itemsOf(state));
}

void HealthPage::setFailed()
{
    m_service->setTextIfChanged(tr("The state could not be read"));
    m_serviceDot->set(Tone::Failed);
    m_needsInstall = false;
    m_install->hide();
    fillItems({});
    m_allClear->hide();
}

void HealthPage::setInstallable(bool installable, bool installing)
{
    m_installable = installable;
    m_installing = installing;
    m_install->setVisible(m_needsInstall && installable);
    m_install->setEnabled(!installing);
}

void HealthPage::fillItems(const QList<std::pair<Tone, QString>> &items)
{
    m_allClear->setVisible(items.isEmpty());
    if (items == m_shown)
        return;
    m_shown = items;
    Ui::clear(m_items);
    for (const auto &[tone, text] : items) {
        auto *card = new Ui::Card;
        card->setToneFill(tone == Tone::Idle ? std::nullopt : std::optional(tone));
        auto *words = new Ui::Text(text);
        words->setWordWrap(true);
        words->setTextInteractionFlags(Qt::TextSelectableByMouse);
        auto *row = new QHBoxLayout(card);
        row->setContentsMargins(14, 11, 14, 11);
        row->setSpacing(10);
        row->addWidget(new Glyph(tone == Tone::Idle ? Icons::Name::Info : Icons::Name::Warning, tone), 0, Qt::AlignTop);
        row->addWidget(words, 1);
        m_items->addWidget(card);
    }
    m_items->addStretch(1);
}
