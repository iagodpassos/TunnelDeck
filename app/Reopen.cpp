#include "Reopen.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QProcess>

#include <sys/stat.h>

using namespace Qt::StringLiterals;

namespace {

struct Identity
{
    QString file;
    dev_t device = 0;
    ino_t inode = 0;
    bool known = false;
};

Identity &remembered()
{
    static Identity id;
    return id;
}

bool identify(const QString &file, dev_t &device, ino_t &inode)
{
    struct stat st{};
    if (::stat(QFile::encodeName(file).constData(), &st) != 0)
        return false;
    device = st.st_dev;
    inode = st.st_ino;
    return true;
}

} // namespace

void Reopen::remember(const QString &file)
{
    Identity &id = remembered();
    id.file = file.isEmpty() ? QCoreApplication::applicationFilePath() : file;
    id.known = identify(id.file, id.device, id.inode);
}

bool Reopen::needed()
{
    const Identity &id = remembered();
    if (!id.known)
        return false;
    dev_t device = 0;
    ino_t inode = 0;
    // a copy put in its place is a new file; one written over is caught by
    // the signature, which the service then refuses as well
    return !identify(id.file, device, inode) || device != id.device || inode != id.inode;
}

bool Reopen::now()
{
    const QString pid = QString::number(QCoreApplication::applicationPid());
#ifdef Q_OS_MACOS
    // the bundle, Contents/MacOS/TunnelDeck up three levels
    const QString target = QDir::cleanPath(QCoreApplication::applicationDirPath() + u"/../.."_s);
    const QString open = u"exec /usr/bin/open \"$1\""_s;
#else
    const QString target = QCoreApplication::applicationFilePath();
    const QString open = u"exec \"$1\""_s;
#endif
    // waits for this one to be gone: a tray app runs once
    const QString script = u"while kill -0 \"$0\" 2>/dev/null; do sleep 0.2; done; "_s + open;
    if (!QProcess::startDetached(u"/bin/sh"_s, {u"-c"_s, script, pid, target}))
        return false;
    QCoreApplication::quit();
    return true;
}
