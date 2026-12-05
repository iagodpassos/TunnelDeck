#pragma once

#include <QString>

// What the service and the Rust library say, in the user's language. Their
// messages are in English with names and numbers filled in: each one known
// here is matched against its template and said again from the
// translation; one not known is shown as it came.
namespace ServiceText {

QString translate(const QString &text);
// openvpn's steps (AUTH, GET_CONFIG...), as words
QString step(const QString &step);

} // namespace ServiceText
