#pragma once

#include <QString>

// When this copy of the app is replaced on disk (an update, a new build) the
// running one no longer matches its signature, and the service turns it
// away: only the new copy, opened again, can be let in.
namespace Reopen {

// the file the app runs from, as it is at start; another for the tests
void remember(const QString &file = {});

// whether that file was replaced, or removed, since
bool needed();

// opens the app again once this one has quit, and quits it; false if it
// could not be arranged. The tunnels are the service's: they stay up.
bool now();

} // namespace Reopen
