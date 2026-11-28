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

/* Releases a string returned by this library. Null is ignored. */
void td_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif
