#pragma once

#include <QLocale>

// The app's words and Qt's own in the language of `locale`, when there is
// a translation for it; English otherwise.
namespace Translations {

// whether the app's own words were found
bool install(const QLocale &locale = QLocale());
void uninstall();

} // namespace Translations
