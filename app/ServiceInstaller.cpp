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
    return {};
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
        else if (error.contains("(-128)"_L1)) // the user cancelled
            emit finished({});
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
    // the path goes as an argument, never as part of the AppleScript
    m_process.start(u"/usr/bin/osascript"_s,
                    {u"-e"_s, u"on run argv"_s, u"-e"_s,
                     u"do shell script quoted form of item 1 of argv with administrator privileges"_s,
                     u"-e"_s, u"end run"_s, QFileInfo(script()).canonicalFilePath()});
}
