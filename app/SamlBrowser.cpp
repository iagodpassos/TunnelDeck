#include "SamlBrowser.h"

#include <QFile>

QString SamlBrowser::autofillScript()
{
    QFile file(QStringLiteral(":/saml/autofill.js"));
    if (!file.open(QIODevice::ReadOnly))
        return {};
    return QString::fromUtf8(file.readAll());
}

QString SamlBrowser::windowTitle(const QString &name)
{
    return tr("Sign in to %1").arg(name);
}

QString SamlBrowser::statusText(Stage stage, const QString &detail)
{
    switch (stage) {
    case Stage::Loading:
        return tr("Loading %1…").arg(detail);
    case Stage::SigningIn:
        return tr("Signing in…");
    case Stage::Approve:
        return detail.isEmpty() ? tr("Approve the sign-in on your phone.")
                                : tr("Approve the sign-in on your phone: %1").arg(detail);
    case Stage::Stopped:
        return tr("The page shows an error, so it is no longer filled in for you. "
                  "Check it and finish signing in yourself.");
    }
    return {};
}
