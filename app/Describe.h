#pragma once

#include "AppState.h"
#include "ui/Theme.h"

#include <QCoreApplication>

// What the windows say about a connection, the same in each of them.
class Describe
{
    Q_DECLARE_TR_FUNCTIONS(Describe)

public:
    static QString name(const ConnectionRow &row);
    // What tells its row from the others', for selections and colors: the
    // profile, or for a connection made outside TunnelDeck, its name and
    // type.
    static QString key(const ConnectionRow &row);
    static QString initials(const ConnectionRow &row, const AppState &state);

    // Where it stands, in full.
    static QString status(const ConnectionRow &row);
    // Where it stands, in a few words; `now` in seconds since the epoch.
    static QString brief(const ConnectionRow &row, qint64 now);
    static Theme::Tone tone(const ConnectionRow &row);

    // "42 min", "3 h 12 min", "2 d 5 h"
    static QString duration(qint64 seconds);
    // How many are up, and how many wait for the user or failed.
    static QString summary(const AppState &state);
    // What the service is up to, for people.
    static QString service(const ServiceState &service);

    // A day, in words: "February 7, 2027"
    static QString day(const QDate &day);
    // Where this copy stands with its license, in full, and its tone.
    static QString license(const LicenseInfo &license);
    static Theme::Tone tone(const LicenseInfo &license);
    // Whom the license is for: "Ana Example (ana@example.com)", "Example
    // Ltd, 40 seats"; empty without one.
    static QString licensee(const LicenseInfo &license);
};
