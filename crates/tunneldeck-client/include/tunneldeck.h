/* C interface of the tunneldeck-client static library (src/ffi.rs). */
#ifndef TUNNELDECK_H
#define TUNNELDECK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Everything the main window and the tray menu show, as a JSON object
 * (docs/ipc.md). Takes a moment: call it off the main thread. Returns null
 * on failure; release the result with td_string_free. */
char *td_state_json(void);

/* Connects a profile: reads its credentials (1Password may ask for
 * approval) and hands the connection to the service. Blocks, for minutes if
 * 1Password asks: call it off the main thread. Returns {"ok": true} or
 * {"ok": false, "error": "..."}, released with td_string_free; how the
 * connection goes then shows in td_state_json. */
char *td_connect(const char *profile_id);

/* Disconnects a profile, or dismisses its failed connection. Returns as
 * td_connect does. */
char *td_disconnect(const char *profile_id);

/* Installs a license for this user, as pasted or as its file holds it,
 * once it checks out. Returns the license's status, as "license" in
 * td_state_json, with "ok": true, or {"ok": false, "error": "..."};
 * release it with td_string_free. */
char *td_license_install(const char *text);

/* Removes this user's license; one installed for the whole computer stays.
 * Returns as td_license_install does. */
char *td_license_remove(void);

/* Gives a connection the one-time code it waits for (state needs_code).
 * Returns as td_connect does. */
char *td_answer(const char *profile_id, const char *code);

/* What the settings window starts from: the profiles in the order of the
 * file, the settings they share, the defaults and the item's fields each
 * stack reads, with "ok": true; or {"ok": false, "error": "..."}. */
char *td_settings_json(void);

/* Saves a profile, as profiles.json has it: in place of the one whose id is
 * `replacing`, or as a new one when that is null. Returns {"ok": true,
 * "id": "..."} or a failure naming the "field" at fault, if any. */
char *td_profile_put(const char *profile_json, const char *replacing);

/* Saves or removes the secrets of a saved profile kept on this computer:
 * {"password": "...", "psk": null}; a value saves it, null or "" removes
 * it. Returns as td_connect does, with "vault": "locked" or "missing" when
 * the passwords file needs its master password, or a new one. The keychain
 * may ask: call it off the main thread. */
char *td_profile_secrets_put(const char *profile_id, const char *secrets_json);

/* The passwords file, on a Linux without a keyring: made with a master
 * password, opened for as long as the process runs (or until locked), or
 * given another master password once open. Return as td_connect does;
 * Argon2 takes a moment: call them off the main thread. */
char *td_vault_create(const char *password);
char *td_vault_unlock(const char *password);
char *td_vault_change(const char *password);
char *td_vault_lock(void);

/* Reads an OpenVPN configuration someone was handed, with the files beside
 * it: {"ok": true, "name": "...", "server": "...", "needs_auth": bool,
 * "has_routing": bool, "has_credentials": bool, "embedded": [...],
 * "missing": [...], "problem": "..." or null}, or {"ok": false, "error":
 * "..."} when the file cannot be read. */
char *td_ovpn_inspect(const char *path);

/* Keeps a copy of that configuration, with its files inline, for a profile's
 * ovpn_file: {"ok": true, "path": "..."} or {"ok": false, "error": "..."}.
 * Removing the profile removes the copy. */
char *td_ovpn_adopt(const char *path);

/* Attaches that configuration, with its files inline, to the 1Password item
 * of a profile (given as profiles.json has it, saved or not), in place of
 * the one the item had: {"ok": true, "name": "...", "size": n, "embedded":
 * [...]} or {"ok": false, "error": "..."}. Blocks while 1Password asks for
 * approval: call it off the main thread. */
char *td_ovpn_store(const char *profile_json, const char *path);

/* Removes a profile. Returns as td_connect does. */
char *td_profile_remove(const char *profile_id);

/* Saves the settings the profiles share. Returns as td_profile_put does,
 * without the id. */
char *td_settings_put(const char *settings_json);

/* Reads a profile's item, saved or not, and tells which fields were found
 * and what would stop the connection; never a value. Blocks, for minutes if
 * 1Password asks: call it off the main thread. */
char *td_profile_check(const char *profile_json);

/* The programs the connections depend on: {"ok": true, "tools": [...]}.
 * Runs them: call it off the main thread. */
char *td_tools_json(void);

/* Where the app listens for tunneldeckctl, which asks it there to connect
 * a profile that signs in through the app's browser (docs/ipc.md). Release
 * the path with td_string_free. */
char *td_app_link_path(void);

/* Removes what dead sessions left behind that TunnelDeck may remove: its own
 * DNS entries, by the service, and the user's temporary files that hold a
 * password: {"ok": true, "removed": [...], "failed": [...]}, lists for
 * people. Takes a moment: call it off the main thread. */
char *td_clean(void);

/* Waits until the service's connections change from `since`, a count it
 * returned before (0 the first time), or for about half a minute without
 * any. Blocks: call it from a thread of its own. Returns {"ok": true,
 * "changes": n}, after which the state is read again and watched from n, or
 * {"ok": false, "error": "..."}; release it with td_string_free. */
char *td_watch(uint64_t since);

/* The history of the connections the service keeps: those that were up, or
 * tried, at some point of from..=to (seconds since the epoch), oldest first,
 * and how the history is set: {"ok": true, "records": [...], "marks": [...],
 * "truncated": bool, "enabled": bool, "keep_months": n} (docs/ipc.md), or
 * {"ok": false, "error": "..."}. Release it with td_string_free. */
char *td_history(uint64_t from, uint64_t to);

/* Asks GitHub whether a newer TunnelDeck came out; nothing of the user's
 * goes with the question. Blocks for up to a quarter of a minute: call it off
 * the main thread. Returns {"ok": true, "current": "0.2.0", "latest":
 * "0.3.0", "newer": bool, "url": "..."} or {"ok": false, "error": "..."}.
 * Release it with td_string_free. */
char *td_update_check(void);

/* Switches the history on (enabled 1) or off (0) and sets for how many months
 * it is kept (0: for ever); a negative value leaves that one as it is.
 * Returns how it stands, {"ok": true, "enabled": bool, "keep_months": n}, or
 * {"ok": false, "error": "..."}. Release it with td_string_free. */
char *td_history_settings(int32_t enabled, int32_t keep_months);

/* Erases the history, but for the connections that still last: {"ok": true}
 * or {"ok": false, "error": "..."}. Release it with td_string_free. */
char *td_history_clear(void);

/* A SAML login in progress. */
typedef struct TdSamlLogin TdSamlLogin;

/* Starts connecting a Cisco profile, with a SAML login: checks that the
 * service is there, reads the profile's item from 1Password (the account and
 * the routes) and asks the gateway how to log in. Blocks, for minutes if 1Password asks
 * for approval: call it off the main thread. Returns a JSON object
 * (docs/ipc.md), released with td_string_free. When it holds "ok": true,
 * *login receives the login, to be given to td_saml_finish or
 * td_saml_cancel; otherwise *login is null. */
char *td_saml_begin(const char *profile_id, TdSamlLogin **login);

/* The password to fill in the login page with, or null. Release it with
 * td_secret_free. */
char *td_saml_password(const TdSamlLogin *login);

/* Trades the token the browser got for the session and hands it to the
 * service, which connects. Blocks: call it off the main thread. Takes login
 * whatever the outcome. Returns as td_connect does, with what the gateway
 * said, if anything, in "message"; how the connection goes then shows in
 * td_state_json(). */
char *td_saml_finish(TdSamlLogin *login, const char *token);

/* Abandons a login. Null is ignored. */
void td_saml_cancel(TdSamlLogin *login);

/* Wipes and releases a secret returned by this library. Null is ignored. */
void td_secret_free(char *s);

/* Releases a string returned by this library. Null is ignored. */
void td_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif
