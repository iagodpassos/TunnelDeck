#pragma once

#include "Notices.h"

#include <QObject>

// Shows notices as the system's notifications: the Notification Center on
// macOS, the desktop's on Linux; through the tray icon where there is none
// (and for a copy of the app that is not a bundle).
class Notifier : public QObject
{
    Q_OBJECT

public:
    explicit Notifier(QObject *parent = nullptr);
    ~Notifier() override;

    void post(const Notice &notice);
    void withdraw(const QStringList &ids);
    void apply(const Notices::Changes &changes);

public slots:
    // the tray icon's message was clicked
    void fallbackClicked();

signals:
    void clicked(const QString &key, const QString &profileId, int action);
    // no notification center: the tray icon shows it
    void fallback(const QString &title, const QString &body);

private:
    // macOS: the delegate that hears the clicks; Linux: the desktop's
    // notifications
    void *m_native = nullptr;
    Notice m_last;
};
