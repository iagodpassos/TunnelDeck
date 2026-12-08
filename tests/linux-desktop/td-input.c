// Clicks and keys for the TunnelDeck tests, through KWin's fake input
// (org_kde_kwin_fake_input), which KWin gives only to programs whose
// .desktop file asks for it (X-KDE-Wayland-Interfaces).
//
//   td-input click X Y [left|right]   a click there, in global coordinates
//   td-input move X Y
//   td-input key CODE...              a key, or a chord (Linux codes: 1 is Esc,
//                                     28 Enter, 29 Ctrl)
//   td-input keys CODE...             keys typed one after the other
#include "fake-input-client-protocol.h"

#include <linux/input-event-codes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wayland-client.h>

static struct org_kde_kwin_fake_input *fake;

static void global(void *data, struct wl_registry *registry, uint32_t name, const char *interface, uint32_t version)
{
    (void)data;
    if (strcmp(interface, org_kde_kwin_fake_input_interface.name) == 0)
        fake = wl_registry_bind(registry, name, &org_kde_kwin_fake_input_interface, version < 4 ? version : 4);
}

static void global_remove(void *data, struct wl_registry *registry, uint32_t name)
{
    (void)data;
    (void)registry;
    (void)name;
}

static const struct wl_registry_listener listener = {global, global_remove};

static void settle(struct wl_display *display)
{
    wl_display_roundtrip(display);
    usleep(60 * 1000);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: td-input click X Y [left|right] | move X Y | key CODE\n");
        return 2;
    }
    struct wl_display *display = wl_display_connect(NULL);
    if (!display) {
        fprintf(stderr, "td-input: no Wayland display\n");
        return 1;
    }
    struct wl_registry *registry = wl_display_get_registry(display);
    wl_registry_add_listener(registry, &listener, NULL);
    wl_display_roundtrip(display);
    if (!fake) {
        fprintf(stderr, "td-input: KWin did not give the fake input (is the .desktop file in place?)\n");
        return 1;
    }
    org_kde_kwin_fake_input_authenticate(fake, "td-input", "TunnelDeck tests");
    settle(display);

    if (strcmp(argv[1], "key") == 0) {
        // a chord: pressed in order, let go the other way round
        for (int i = 2; i < argc; ++i) {
            org_kde_kwin_fake_input_keyboard_key(fake, (uint32_t)atoi(argv[i]), WL_KEYBOARD_KEY_STATE_PRESSED);
            settle(display);
        }
        for (int i = argc - 1; i >= 2; --i) {
            org_kde_kwin_fake_input_keyboard_key(fake, (uint32_t)atoi(argv[i]), WL_KEYBOARD_KEY_STATE_RELEASED);
            settle(display);
        }
    } else if (strcmp(argv[1], "keys") == 0) {
        // typed one after the other
        for (int i = 2; i < argc; ++i) {
            org_kde_kwin_fake_input_keyboard_key(fake, (uint32_t)atoi(argv[i]), WL_KEYBOARD_KEY_STATE_PRESSED);
            wl_display_roundtrip(display);
            org_kde_kwin_fake_input_keyboard_key(fake, (uint32_t)atoi(argv[i]), WL_KEYBOARD_KEY_STATE_RELEASED);
            settle(display);
        }
    } else if (argc >= 4) {
        const double x = atof(argv[2]);
        const double y = atof(argv[3]);
        org_kde_kwin_fake_input_pointer_motion_absolute(fake, wl_fixed_from_double(x), wl_fixed_from_double(y));
        settle(display);
        if (strcmp(argv[1], "click") == 0) {
            const uint32_t button = argc >= 5 && strcmp(argv[4], "right") == 0 ? BTN_RIGHT : BTN_LEFT;
            org_kde_kwin_fake_input_button(fake, button, WL_POINTER_BUTTON_STATE_PRESSED);
            settle(display);
            org_kde_kwin_fake_input_button(fake, button, WL_POINTER_BUTTON_STATE_RELEASED);
            settle(display);
        }
    } else {
        fprintf(stderr, "td-input: what to do?\n");
        return 2;
    }
    wl_display_disconnect(display);
    return 0;
}
