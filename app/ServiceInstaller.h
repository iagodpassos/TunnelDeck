#pragma once

#include <QObject>
#include <QProcess>

// Installs the service with the script that comes with the app, after
// macOS asks for an administrator's password.
class ServiceInstaller : public QObject
{
    Q_OBJECT

public:
    explicit ServiceInstaller(QObject *parent = nullptr);

    // Only the packaged app can: elsewhere, the package that installs the
    // app installs the service too.
    static bool isAvailable();
    bool isRunning() const { return m_process.state() != QProcess::NotRunning; }

    void install();

signals:
    // `error` is empty when it worked and when the user gave up.
    void finished(const QString &error);

private:
    QProcess m_process;
};
