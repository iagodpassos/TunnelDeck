/* C interface of the tunneldeck-client static library (src/ffi.rs). */
#ifndef TUNNELDECK_H
#define TUNNELDECK_H

#ifdef __cplusplus
extern "C" {
#endif

/* Everything the main window and the tray menu show, as a JSON object
 * (docs/ipc.md). Takes a moment: call it off the main thread. Returns null
 * on failure; release the result with td_string_free. */
char *td_state_json(void);

/* A SAML login in progress. */
typedef struct TdSamlLogin TdSamlLogin;

/* Starts the SAML login of a profile: reads its credentials from 1Password
 * and asks the gateway how to log in. Blocks, for minutes if 1Password asks
 * for approval: call it off the main thread. Returns a JSON object
 * (docs/ipc.md), released with td_string_free. When it holds "ok": true,
 * *login receives the login, to be given to td_saml_finish or
 * td_saml_cancel; otherwise *login is null. */
char *td_saml_begin(const char *profile_id, TdSamlLogin **login);

/* The password to fill in the login page with, or null. Release it with
 * td_secret_free. */
char *td_saml_password(const TdSamlLogin *login);

/* Trades the token the browser got for the session and saves the session
 * for openconnect. Blocks: call it off the main thread. Takes login whatever
 * the outcome. Returns a JSON object, released with td_string_free. */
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
