#include "ServiceInstaller.h"

#include <QCoreApplication>
#include <QFileInfo>

using namespace Qt::StringLiterals;

namespace {

QString script()
{
#ifdef Q_OS_MACOS
    return QCoreApplication::applicationDirPath() + "/../Resources/install-helper.sh"_L1;
#else
    // beside the app as installed (not where it was built)
    return QCoreApplication::applicationDirPath() + u'/' + QStringLiteral(TUNNELDECK_INSTALLER);
#endif
}

// What says that the user gave up at the password.
bool cancelled([[maybe_unused]] int code, [[maybe_unused]] const QString &error)
{
#ifdef Q_OS_MACOS
    return error.contains("(-128)"_L1);
#else
    // pkexec, when its dialog is dismissed
    return code == 126;
#endif
}

} // namespace

ServiceInstaller::ServiceInstaller(QObject *parent)
    : QObject(parent)
{
    connect(&m_process, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
        const QString error = QString::fromUtf8(m_process.readAllStandardError()).trimmed();
        if (status == QProcess::NormalExit && code == 0)
            emit finished({});
        else if (cancelled(code, error))
            emit finished({});
#ifndef Q_OS_MACOS
        // no polkit agent in the app's session (started over ssh, or a
        // desktop without one): pkexec looked for a terminal it has not
        else if (error.contains("authentication agent"_L1))
            emit finished(tr("There is no window here to ask for an administrator's password. In a terminal, run: sudo %1")
                              .arg(QFileInfo(script()).canonicalFilePath()));
#endif
        else
            emit finished(error.isEmpty() ? tr("The installation failed") : error);
    });
    connect(&m_process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        // any other error is followed by finished()
        if (error == QProcess::FailedToStart)
            emit finished(m_process.errorString());
    });
}

bool ServiceInstaller::isAvailable()
{
    const QFileInfo info(script());
    return info.isFile() && info.isExecutable();
}

void ServiceInstaller::install()
{
    if (isRunning())
        return;
#ifdef Q_OS_MACOS
    // the path goes as an argument, never as part of the AppleScript
    m_process.start(u"/usr/bin/osascript"_s,
                    {u"-e"_s, u"on run argv"_s, u"-e"_s,
                     u"do shell script quoted form of item 1 of argv with administrator privileges"_s,
                     u"-e"_s, u"end run"_s, QFileInfo(script()).canonicalFilePath()});
#else
    // polkit asks for the password, in the desktop's own dialog
    m_process.start(u"/usr/bin/pkexec"_s, {QFileInfo(script()).canonicalFilePath()});
#endif
}
