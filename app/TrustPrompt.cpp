#include "TrustPrompt.h"

#include "ui/Widgets.h"

#include <QHBoxLayout>
#include <QVBoxLayout>

using namespace Qt::StringLiterals;

TrustPrompt::TrustPrompt(const QString &connection, const QString &digest, QWidget *parent) : QDialog(parent)
{
    // a sheet on the window
    setWindowModality(Qt::WindowModal);
    setWindowFlag(Qt::Sheet);
    const QString title = tr("Trust the server of %1?").arg(connection);
    setWindowTitle(title);

    auto *badge = new Ui::Badge(Icons::Name::Shield, QColor(0xff9f0a), QColor(0xff6b3d), 44);
    auto *heading = new Ui::Text(title, 1.15, QFont::DemiBold);
    heading->setWordWrap(true);
    auto *intro = new Ui::Text(tr("It did not show a certificate that this computer knows, which is common with "
                                  "company VPNs. If you were given a fingerprint, it should be this one:"),
                               0.95, QFont::Normal, Ui::Text::Ink::Secondary);
    intro->setWordWrap(true);
    QString shown;
    for (int i = 0; i < digest.size(); i += 4)
        shown += (i == 0 ? u""_s : i % 32 == 0 ? u"\n"_s : u" "_s) + digest.mid(i, 4).toUpper();
    m_code = new Ui::CodeBlock;
    m_code->setText(shown);
    m_code->setAccessibleName(tr("Fingerprint"));
    auto *after = new Ui::Text(tr("Trust it only if you are sure of the address. TunnelDeck asks again if the "
                                  "server ever shows another certificate."),
                               0.9, QFont::Normal, Ui::Text::Ink::Faint);
    after->setWordWrap(true);

    m_refuse = new Ui::Button(tr("Do Not Trust"));
    connect(m_refuse, &QPushButton::clicked, this, &QDialog::reject);
    m_trust = new Ui::Button(tr("Trust and Connect"), Ui::Button::Kind::Primary);
    connect(m_trust, &QPushButton::clicked, this, &QDialog::accept);
    // Return is not a yes to this
    m_trust->setAutoDefault(false);
    m_refuse->setAutoDefault(true);
    m_refuse->setDefault(true);
    auto *buttons = new QHBoxLayout;
    buttons->setSpacing(8);
    buttons->addStretch(1);
    buttons->addWidget(m_refuse);
    buttons->addWidget(m_trust);

    auto *words = new QVBoxLayout;
    words->setSpacing(10);
    words->addWidget(heading);
    words->addWidget(intro);
    words->addWidget(m_code);
    words->addWidget(after);
    auto *top = new QHBoxLayout;
    top->setSpacing(14);
    top->addWidget(badge, 0, Qt::AlignTop);
    top->addLayout(words, 1);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(22, 22, 22, 18);
    layout->setSpacing(18);
    layout->addLayout(top);
    layout->addLayout(buttons);
    setFixedWidth(500);
}

QString TrustPrompt::fingerprint() const
{
    return m_code->text();
}
