#include "SamlBrowser.h"

// The Qt WebEngine browser comes with the Linux service.

bool SamlBrowser::isSupported()
{
    return false;
}

SamlBrowser *SamlBrowser::create(QObject *)
{
    return nullptr;
}
