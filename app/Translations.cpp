#include "Translations.h"

#include <QCoreApplication>
#include <QLibraryInfo>
#include <QTranslator>

using namespace Qt::StringLiterals;

namespace {

QTranslator &words()
{
    static QTranslator t;
    return t;
}

QTranslator &qtWords()
{
    static QTranslator t;
    return t;
}

} // namespace

bool Translations::install(const QLocale &locale)
{
    uninstall();
    // English has a file too: its plural forms
    const bool found = words().load(locale, u"tunneldeck"_s, u"_"_s, u":/i18n"_s);
    if (found)
        QCoreApplication::installTranslator(&words());
    // embedded on macOS; from the system elsewhere
    if (qtWords().load(locale, u"qtbase"_s, u"_"_s, u":/i18n"_s)
        || qtWords().load(locale, u"qtbase"_s, u"_"_s, QLibraryInfo::path(QLibraryInfo::TranslationsPath)))
        QCoreApplication::installTranslator(&qtWords());
    return found;
}

void Translations::uninstall()
{
    QCoreApplication::removeTranslator(&words());
    QCoreApplication::removeTranslator(&qtWords());
}
