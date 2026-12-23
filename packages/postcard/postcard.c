/* Standalone releases include their own greeting. Other releases resolve
 * the installed Hello bundle on each launch. */
#include <srvros/account_store_session.h>
#include <srvros/app_store.h>
#include <srvros/desk_app.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static struct desk_app app;

static int read_greeting(char *text, size_t capacity) {
    char path[SRV_BUNDLE_PATH];
    if (srv_bundle_resource_path(path, sizeof(path), "greeting.txt")) {
        FILE *local = fopen(path, "r");
        if (local) {
            char *line = fgets(text, capacity, local);
            if (fclose(local) || !line) return 0;
            text[strcspn(text, "\r\n")] = 0;
            return 2;
        }
    }
    struct srv_profile_session session;
    struct srv_bundle hello;
    if (!srv_profile_session_from_env(&session) || !srv_profile_has_store(&session) ||
        srv_bundle_find_profile(session.home, "example.hello", &hello) != SRV_BUNDLE_OK) return 0;
    int length = snprintf(path, sizeof(path), "%s/Contents/resources/greeting.txt", hello.root);
    if (length <= 0 || (size_t)length >= sizeof(path)) return 0;
    FILE *file = fopen(path, "r");
    if (!file) return 0;
    char *line = fgets(text, (int)capacity, file);
    if (fclose(file) || !line) return 0;
    text[strcspn(text, "\r\n")] = 0;
    return *text != 0;
}

static void paint(struct desk_canvas *c, const char *greeting) {
    int w = c->width, h = c->height;
    desk_fill(c, c->clip, 0xfff8e7);
    if (w > 80 && h > 110) {
        int left = 12, right = w - 12, bottom = h - 54, height = bottom - 12;
        desk_fill(c, (struct desk_rect){left, 12, right - left, height}, 0xffb684);
        int radius = height / 6, sun = w * 7 / 10;
        for (int y = -radius; y <= radius; y++) {
            int x = radius;
            while (x * x + y * y > radius * radius) x--;
            desk_fill(c, (struct desk_rect){sun - x, 12 + height / 3 + y, x * 2 + 1, 1}, 0xffedb4);
        }
        for (int x = left; x < right; x++) {
            int t = (x - left) * 1000 / (right - left);
            int far = 12 + height * (330 + abs(t - 310)) / 1000;
            int near = 12 + height * (490 + abs(t - 850) / 2) / 1000;
            desk_fill(c, (struct desk_rect){x, far, 1, bottom - far}, 0x986079);
            desk_fill(c, (struct desk_rect){x, near, 1, bottom - near}, 0x394663);
        }
        desk_fill(c, (struct desk_rect){left, bottom - height / 5, right - left, height / 5}, 0x216270);
        for (int i = 0; i < 4; i++) {
            int len = radius * (5 - i) / 3;
            desk_fill(c, (struct desk_rect){sun - len / 2 + (i % 2) * 5, bottom - height / 6 + i * height / 24, len, 1}, 0xffcc9f);
        }
    }
    desk_text(c, &desk_font_20, (w - desk_text_width(&desk_font_20, greeting)) / 2,
              h > 110 ? h - 39 : (h - 24) / 2, greeting, 0x263953);
}

int main(int argc, char **argv) {
    char greeting[96];
    int source = read_greeting(greeting, sizeof(greeting));
    if (!source) {
        fputs("Postcard needs the greeting from the installed Hello app.\n", stderr);
        return 1;
    }
    if (argc == 2 && !strcmp(argv[1], "--check")) {
        printf("Postcard from %s: %s\n", source == 2 ? "bundle" : "example.hello", greeting);
        return 0;
    }
    if (desk_app_open(&app, "Postcard", 440, 300)) return 1;
    while (!app.closed && !app.failed) {
        struct desk_packet event;
        int received = desk_app_poll(&app, &event);
        if (received < 0 || (received == 1 && event.type == DESK_CLOSE_REQUEST)) break;
        struct desk_canvas canvas;
        if (desk_app_canvas(&app, &canvas) == 1) {
            paint(&canvas, greeting);
            if (desk_app_present(&app) < 0) break;
        }
        if (!received && desk_app_wait(&app, 10) < 0) usleep(10000);
    }
    desk_app_close(&app);
    return app.failed;
}
