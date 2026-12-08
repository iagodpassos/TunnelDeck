#pragma once

#include <QString>

// What the service and the Rust library say, in the user's language. Their
// messages are in English with names and numbers filled in: each one known
// here is matched against its template and said again from the
// translation; one not known is shown as it came.
namespace ServiceText {

QString translate(const QString &text);

// What a failure says of the passwords file: whether it needs its master
// password, or to be made first.
enum class Vault { Fine, Locked, Missing };
Vault vault(const QString &error);
// openvpn's steps (AUTH, GET_CONFIG...), as words
QString step(const QString &step);

} // namespace ServiceText
