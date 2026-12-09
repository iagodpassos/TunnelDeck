#include "SamlBrowser.h"

// Built without Qt WebEngine: no browser for the SAML login.

bool SamlBrowser::isSupported()
{
    return false;
}

SamlBrowser *SamlBrowser::create(QObject *)
{
    return nullptr;
}
