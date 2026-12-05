#include "Notifier.h"

Notifier::Notifier(QObject *parent)
    : QObject(parent)
{
}

Notifier::~Notifier() = default;

void Notifier::post(const Notice &notice)
{
    m_last = notice;
    emit fallback(notice.title, notice.body);
}

void Notifier::withdraw(const QStringList &)
{
}

void Notifier::apply(const Notices::Changes &changes)
{
    withdraw(changes.withdrawn);
    for (const Notice &n : changes.posted)
        post(n);
}

void Notifier::fallbackClicked()
{
    if (!m_last.key.isEmpty())
        emit clicked(m_last.key, m_last.profileId, int(m_last.action));
}
