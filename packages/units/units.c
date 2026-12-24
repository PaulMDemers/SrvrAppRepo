/* Units uses millionths, with one rounding operation per conversion. */
#include <stdio.h>
#include <string.h>

struct pair {
    const char *label, *from, *to;
    long long numerator, denominator, offset;
};

#define SCALE 1000000LL
static const struct pair pairs[] = {
    {"Temperature", "C", "F", 9, 5, 32 * SCALE},
    {"Distance", "mi", "km", 1609344, 1000000, 0},
    {"Length", "in", "cm", 254, 100, 0},
    {"Mass", "lb", "kg", 45359237, 100000000, 0},
    {"Storage", "GiB", "MiB", 1024, 1, 0},
};
#define COUNT (sizeof(pairs) / sizeof(pairs[0]))

static int parse(const char *s, long long *value) {
    int sign = *s == '-' ? -1 : 1;
    if (*s == '-' || *s == '+') s++;
    int digits = 0;
    long long whole = 0, frac = 0, place = SCALE;
    while (*s >= '0' && *s <= '9') {
        whole = whole * 10 + *s++ - '0';
        if (whole >= SCALE) return 0;
        digits = 1;
    }
    if (*s == '.') {
        s++;
        while (*s >= '0' && *s <= '9') {
            place /= 10;
            if (!place) return 0;
            frac += place * (*s++ - '0');
            digits = 1;
        }
    }
    *value = sign * (whole * SCALE + frac);
    return digits && !*s;
}

static int convert(char *out, size_t size, const struct pair *p, int reverse, const char *input) {
    long long value;
    if (!parse(input, &value)) return 0;
    const long long n = reverse ? p->denominator : p->numerator;
    const long long d = reverse ? p->numerator : p->denominator;
    if (reverse) value -= p->offset;
    /* Divide first so the largest permitted mass still fits in 64 bits. */
    long long result = value / d * n + ((value % d) * n + (value < 0 ? -d : d) / 2) / d;
    if (!reverse) result += p->offset;
    long long magnitude = result < 0 ? -result : result;
    int len = snprintf(out, size, "%s%lld.%06lld", result < 0 ? "-" : "",
                       magnitude / SCALE, magnitude % SCALE);
    if (len <= 0 || (size_t)len >= size) return 0;
    while (len && out[len - 1] == '0') out[--len] = 0;
    if (len && out[len - 1] == '.') out[--len] = 0;
    return 1;
}

#ifndef UNITS_CLI_ONLY
#include <srvros/desk_app.h>
#include <srvros/desk_theme_preferences.h>
#include <srvros/desk_ui.h>
#include <srvros/sys.h>
#include <unistd.h>

enum { INPUT = 1, SWAP, FIRST_PAIR };
static struct desk_app window;
static struct desk_ui ui;
static struct desk_edit field;
static struct desk_button buttons[COUNT], swap;
static struct desk_text_buffer text;
static char input[48], history[48];
static unsigned selected;
static int reverse, quit;

static void layout(void) {
    struct desk_theme theme = desk_app_theme(&window);
    int width = (int)window.width, usable = width >= 400;
    for (unsigned i = 0; i < COUNT; i++)
        desk_button_configure(&buttons[i], (struct desk_rect){16, 18 + 42 * (int)i, 138, 34}, usable);
    desk_edit_configure(&field, (struct desk_rect){178, 51, usable ? width - 198 : 1, 36}, theme.body, usable);
    desk_button_configure(&swap, (struct desk_rect){178, 184, 132, 34}, usable);
}

static void draw(struct desk_canvas *c) {
    struct desk_theme theme = desk_app_theme(&window);
    desk_fill(c, c->clip, theme.surface);
    if (c->width < 400 || c->height < 230) {
        desk_text(c, theme.body, 14, 16, "Enlarge the window to convert.", theme.text);
        return;
    }
    const struct pair *p = &pairs[selected];
    char caption[80], result[48];
    snprintf(caption, sizeof(caption), "%s in %s", p->label, reverse ? p->to : p->from);
    desk_text(c, theme.body, 178, 20, caption, theme.text);
    desk_ui_draw(c, &ui, &theme);
    if (convert(result, sizeof(result), p, reverse, input)) {
        snprintf(caption, sizeof(caption), "%s %s", result, reverse ? p->from : p->to);
        desk_label_draw(c, (struct desk_rect){178, 110, c->width - 198, 38}, &desk_font_20, caption, theme.text);
    } else {
        desk_text(c, theme.body, 178, 105, "Enter a decimal number", theme.muted);
        desk_text(c, theme.body, 178, 131, "up to 999999.999999.", theme.muted);
    }
}

static void dispatch(const struct desk_packet *packet) {
    struct desk_action event = {0};
    if (packet->type == DESK_KEY) {
        struct srv_key_event key;
        memcpy(&key, packet->text, sizeof(key));
        if (key.usage == SRV_KEY_ESCAPE && (key.flags & SRV_KEY_DOWN_EVENT)) quit = 1;
        else event = desk_ui_key(&ui, &key);
    } else if (packet->type == DESK_POINTER) {
        struct desk_widget_event mouse = {
            .type = packet->value & DESK_POINTER_CANCEL ? DESK_WIDGET_CANCEL : DESK_WIDGET_POINTER,
            .x = packet->x, .y = packet->y, .down = (packet->value & DESK_POINTER_LEFT) != 0,
            .pressed = (packet->value & DESK_POINTER_PRESS) != 0,
        };
        event = desk_ui_pointer(&ui, mouse, srv_monotonic_us());
    } else if (packet->type == DESK_CONFIGURE || packet->type == DESK_FOCUS) layout();
    if (event.flags & DESK_WIDGET_ACTIVATED) {
        if (event.id == SWAP) reverse = !reverse;
        if (event.id >= FIRST_PAIR && event.id < FIRST_PAIR + COUNT) {
            selected = event.id - FIRST_PAIR;
            reverse = 0;
        }
    }
    if (event.flags) window.dirty = 1;
}

static int desktop(void) {
    desk_ui_init(&ui);
    desk_text_buffer_init(&text, input, history, sizeof(input));
    desk_text_buffer_set(&text, "20", 2);
    desk_edit_init(&field, &text, 0);
    desk_ui_add(&ui, INPUT, DESK_CONTROL_EDIT, &field, NULL);
    desk_button_centered(&swap, 1);
    desk_ui_add(&ui, SWAP, DESK_CONTROL_BUTTON, &swap, "Swap units");
    for (unsigned i = 0; i < COUNT; i++) {
        desk_button_centered(&buttons[i], 1);
        desk_ui_add(&ui, FIRST_PAIR + i, DESK_CONTROL_BUTTON, &buttons[i], pairs[i].label);
    }
    if (desk_app_open(&window, "Units", 520, 240)) return 1;
    layout();
    desk_ui_focus(&ui, INPUT);
    desk_text_buffer_select(&text, 0, 2);
    while (!quit && !window.closed && !window.failed) {
        struct desk_packet packet;
        int got = desk_app_poll(&window, &packet);
        if (got < 0 || (got == 1 && packet.type == DESK_CLOSE_REQUEST)) break;
        if (got == 1) dispatch(&packet);
        struct desk_canvas canvas;
        if (desk_app_canvas(&window, &canvas) == 1) {
            draw(&canvas);
            if (desk_app_present(&window) < 0) break;
        }
        if (!got && desk_app_wait(&window, 10) < 0) usleep(10000);
    }
    desk_app_close(&window);
    return window.failed;
}
#endif

int main(int argc, char **argv) {
#ifndef UNITS_CLI_ONLY
    if (argc == 1) return desktop();
#endif
    if (argc == 5 && !strcmp(argv[1], "--convert")) {
        for (unsigned i = 0; i < COUNT; ++i) {
            const struct pair *p = &pairs[i];
            int reverse = !strcmp(argv[3], p->to) && !strcmp(argv[4], p->from);
            if (!reverse && (strcmp(argv[3], p->from) || strcmp(argv[4], p->to))) continue;
            char result[48];
            if (!convert(result, sizeof(result), p, reverse, argv[2])) {
                fputs("Enter a number between -999999.999999 and 999999.999999 with up to six decimals.\n", stderr);
                return 2;
            }
            printf("%s %s\n", result, argv[4]);
            return 0;
        }
    }
    fputs("Usage: units --convert NUMBER FROM TO\nPairs (either direction):", stderr);
    for (unsigned i = 0; i < COUNT; i++) fprintf(stderr, " %s/%s", pairs[i].from, pairs[i].to);
    fputc('\n', stderr);
    return 2;
}
