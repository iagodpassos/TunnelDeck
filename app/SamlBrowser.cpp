#include "SamlBrowser.h"

#include <QFile>

QString SamlBrowser::autofillScript()
{
    QFile file(QStringLiteral(":/saml/autofill.js"));
    if (!file.open(QIODevice::ReadOnly))
        return {};
    return QString::fromUtf8(file.readAll());
}
