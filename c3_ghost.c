// ============================================================
//  C3 GHOST — Flipper Zero UI Controller
//  Converted from ESP32-C3 + ST7735 (Adafruit_GFX) source.
//
//  Architecture:
//    Flipper Zero <--UART--> ESP32-C3 WiFi module
//
//  The Flipper acts as a menu + display controller.
//  All WiFi commands are forwarded to the ESP32 over UART.
//  Results are received back as text lines and displayed.
//
//  UART protocol (plain text, newline-terminated):
//    Flipper  -> ESP32:  "CMD:<command>\n"
//    ESP32   -> Flipper: "DATA:<payload>\n"  or  "OK\n" / "ERR\n"
// ============================================================

#include "c3_ghost.h"
#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// ──────────────────────────────────────────────────────────
//  Forward declarations
// ──────────────────────────────────────────────────────────
static void c3_ghost_draw_cb(Canvas* canvas, void* ctx);
static bool c3_ghost_input_cb(InputEvent* event, void* ctx);

// ──────────────────────────────────────────────────────────
//  App allocation / free
// ──────────────────────────────────────────────────────────
C3GhostApp* c3_ghost_alloc(void) {
    C3GhostApp* app = malloc(sizeof(C3GhostApp));
    memset(app, 0, sizeof(C3GhostApp));

    app->state       = STATE_MAIN_MENU;
    app->menu_index  = 0;
    app->sub_index   = 0;
    app->channel     = 1;
    app->running     = false;
    app->net_count   = 0;
    app->probe_count = 0;
    app->pkt_total   = 0;
    app->pkt_mgmt    = 0;
    app->pkt_data    = 0;
    app->pkt_beacon  = 0;
    app->pkt_probe   = 0;
    app->pkt_deauth  = 0;
    app->client_count = 0;
    snprintf(app->status_line, sizeof(app->status_line), "OK=Select  Back=Exit");

    app->view_port = view_port_alloc();
    view_port_draw_callback_set(app->view_port, c3_ghost_draw_cb, app);
    view_port_input_callback_set(app->view_port, c3_ghost_input_cb, app);

    app->gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    app->event_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->mutex       = furi_mutex_alloc(FuriMutexTypeNormal);

    app->notifications = furi_record_open(RECORD_NOTIFICATION);

    // UART for ESP32 comms (USART1 — exposed on GPIO pins 13/14)
    furi_hal_serial_control_acquire(FuriHalSerialIdUsart);
    furi_hal_serial_init(FuriHalSerialIdUsart, 115200);

    return app;
}

void c3_ghost_free(C3GhostApp* app) {
    furi_hal_serial_deinit(FuriHalSerialIdUsart);
    furi_hal_serial_control_release(FuriHalSerialIdUsart);

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_NOTIFICATION);
    view_port_free(app->view_port);
    furi_message_queue_free(app->event_queue);
    furi_mutex_free(app->mutex);
    free(app);
}

// ──────────────────────────────────────────────────────────
//  UART helpers
// ──────────────────────────────────────────────────────────
void uart_send_cmd(C3GhostApp* app, const char* cmd) {
    char buf[64];
    snprintf(buf, sizeof(buf), "CMD:%s\n", cmd);
    furi_hal_serial_tx(FuriHalSerialIdUsart, (const uint8_t*)buf, strlen(buf));
    (void)app;
}

// Non-blocking single-line read (returns false if nothing available)
bool uart_readline(C3GhostApp* app, char* out, size_t maxlen) {
    (void)app;
    size_t i = 0;
    uint8_t b;
    while(i < maxlen - 1) {
        if(furi_hal_serial_async_rx(FuriHalSerialIdUsart, &b) != FuriStatusOk) break;
        if(b == '\n') { out[i] = '\0'; return i > 0; }
        out[i++] = (char)b;
    }
    out[i] = '\0';
    return false;
}

// ──────────────────────────────────────────────────────────
//  Draw helpers
// ──────────────────────────────────────────────────────────

// Draw a filled selection highlight, then white text on top
static void draw_selected_row(Canvas* canvas, int y, const char* text) {
    canvas_draw_box(canvas, 0, y - 9, 128, 11);
    canvas_set_color(canvas, ColorWhite);
    canvas_draw_str(canvas, 4, y, text);
    canvas_set_color(canvas, ColorBlack);
}

static void draw_normal_row(Canvas* canvas, int y, const char* text) {
    canvas_draw_str(canvas, 4, y, text);
}

// Bottom status bar
static void draw_status(Canvas* canvas, const char* text) {
    canvas_draw_str(canvas, 0, 63, text);
}

// Title bar (inverted strip at top)
static void draw_title(Canvas* canvas, const char* text) {
    canvas_draw_box(canvas, 0, 0, 128, 11);
    canvas_set_color(canvas, ColorWhite);
    canvas_draw_str(canvas, 4, 9, text);
    canvas_set_color(canvas, ColorBlack);
}

// ──────────────────────────────────────────────────────────
//  Screen renderers
// ──────────────────────────────────────────────────────────
static const char* MAIN_ITEMS[] = {
    "WiFi Scan",
    "WiFi Analyzer",
    "Beacon Spam",
    "Deauth Attack",
    "Probe Sniff",
    "Pkt Monitor",
    "Evil Twin",
    "System Info",
    "Settings",
};
#define MAIN_ITEM_COUNT 9
#define ROWS_VISIBLE    5   // rows that fit between title and status bar

static void draw_main_menu(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "C3 GHOST");

    // Scroll window
    int start = app->menu_index - 2;
    if(start < 0) start = 0;
    if(start > MAIN_ITEM_COUNT - ROWS_VISIBLE) start = MAIN_ITEM_COUNT - ROWS_VISIBLE;

    for(int i = start; i < MAIN_ITEM_COUNT && i < start + ROWS_VISIBLE; i++) {
        int y = 12 + (i - start) * 10;
        char label[28];
        snprintf(label, sizeof(label), "%s", MAIN_ITEMS[i]);

        if(i == app->menu_index) {
            draw_selected_row(canvas, y + 8, label);
        } else {
            draw_normal_row(canvas, y + 8, label);
        }
    }

    char ch_buf[24];
    snprintf(ch_buf, sizeof(ch_buf), "CH:%d  OK=sel  Bk=exit", app->channel);
    draw_status(canvas, ch_buf);
}

static void draw_splash(Canvas* canvas) {
    canvas_set_font(canvas, FontBigNumbers);
    canvas_draw_str(canvas, 20, 28, "C3");
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str(canvas, 44, 28, "GHOST");
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 22, 42, "Pentest Toolkit");
    canvas_draw_str(canvas, 30, 54, "via ESP32-C3");
}

static void draw_wifi_scan(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "WiFi Scan");

    if(app->net_count == 0) {
        canvas_draw_str(canvas, 4, 30, "Press OK to scan");
        draw_status(canvas, "OK=scan  Back=exit");
        return;
    }

    int start = app->sub_index;
    if(start > app->net_count - ROWS_VISIBLE) start = app->net_count - ROWS_VISIBLE;
    if(start < 0) start = 0;

    for(int i = start; i < app->net_count && i < start + ROWS_VISIBLE; i++) {
        int y = 12 + (i - start) * 10;
        char line[28];
        char enc = (app->networks[i].open) ? ' ' : '*';
        snprintf(line, sizeof(line), "%.14s %c%d",
                 app->networks[i].ssid, enc, app->networks[i].rssi);

        if(i == app->sub_index) {
            draw_selected_row(canvas, y + 8, line);
        } else {
            draw_normal_row(canvas, y + 8, line);
        }
    }

    char st[32];
    snprintf(st, sizeof(st), "%d APs  OK=detail", app->net_count);
    draw_status(canvas, st);
}

static void draw_net_detail(Canvas* canvas, C3GhostApp* app) {
    if(app->sub_index >= app->net_count) return;
    WifiNetwork* n = &app->networks[app->sub_index];

    draw_title(canvas, n->ssid);

    char line[32];
    snprintf(line, sizeof(line), "BSSID: %s", n->bssid);
    canvas_draw_str(canvas, 2, 20, line);
    snprintf(line, sizeof(line), "RSSI : %d dBm", n->rssi);
    canvas_draw_str(canvas, 2, 30, line);
    snprintf(line, sizeof(line), "Ch   : %d", n->channel);
    canvas_draw_str(canvas, 2, 40, line);
    snprintf(line, sizeof(line), "Enc  : %s", n->open ? "OPEN" : "WPA2");
    canvas_draw_str(canvas, 2, 50, line);

    draw_status(canvas, "Back=return");
}

static void draw_analyzer(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "WiFi Analyzer");

    // Channel usage bar chart (channels 1-13)
    int bar_w = 8;
    for(int c = 1; c <= 13; c++) {
        int count = app->ch_count[c];
        int h = count * 6;
        if(h > 30) h = 30;
        int x = (c - 1) * 9 + 4;
        if(h > 0) canvas_draw_box(canvas, x, 52 - h, bar_w, h);
        // Invert the busiest channels
        if(count > 2) {
            canvas_draw_box(canvas, x, 52 - h - 1, bar_w, 3);
        }
        char num[3];
        snprintf(num, sizeof(num), "%d", c);
        canvas_draw_str(canvas, x + (c < 10 ? 2 : 0), 62, num);
    }

    char info[24];
    snprintf(info, sizeof(info), "APs: %d  Back=exit", app->net_count);
    draw_status(canvas, info);
}

static void draw_beacon_spam(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "BEACON SPAM");

    canvas_draw_str(canvas, 4, 21, "Spamming SSIDs via");
    canvas_draw_str(canvas, 4, 31, "ESP32 module...");

    char burst[28];
    snprintf(burst, sizeof(burst), "Bursts: %lu", (unsigned long)app->burst_count);
    canvas_draw_str(canvas, 4, 43, burst);

    if(app->running) {
        canvas_draw_str(canvas, 4, 53, "[ ACTIVE ]");
    } else {
        canvas_draw_str(canvas, 4, 53, "[ STOPPED ]");
    }

    draw_status(canvas, app->running ? "OK=stop" : "OK=start  Back=exit");
}

static void draw_deauth(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "DEAUTH ATTACK");

    if(app->net_count == 0) {
        canvas_draw_str(canvas, 4, 25, "No APs — scan first");
        draw_status(canvas, "Back=exit");
        return;
    }

    WifiNetwork* n = &app->networks[app->sub_index];
    canvas_draw_str(canvas, 4, 21, "Target:");
    canvas_draw_str(canvas, 4, 31, n->ssid);
    canvas_draw_str(canvas, 4, 41, n->bssid);

    char frames[28];
    snprintf(frames, sizeof(frames), "Frames: %lu", (unsigned long)app->frame_count);
    canvas_draw_str(canvas, 4, 51, frames);

    draw_status(canvas, app->running ? "OK=stop" : "OK=start  Back=exit");
}

static void draw_probe_sniff(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "Probe Sniffer");

    char cnt[24];
    snprintf(cnt, sizeof(cnt), "Devices: %d", app->probe_count);
    canvas_draw_str(canvas, 4, 20, cnt);

    for(int i = 0; i < app->probe_count && i < 4; i++) {
        int y = 29 + i * 9;
        char line[32];
        ProbeRecord* p = &app->probes[i];
        snprintf(line, sizeof(line), "%s %.8s",
                 p->mac_short, p->ssid[0] ? p->ssid : "(any)");
        canvas_draw_str(canvas, 2, y, line);
    }

    draw_status(canvas, app->running ? "OK=stop" : "OK=start  Back=exit");
}

static void draw_pkt_monitor(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "Pkt Monitor");

    char line[28];
    snprintf(line, sizeof(line), "Total :%lu", (unsigned long)app->pkt_total);
    canvas_draw_str(canvas, 2, 19, line);
    snprintf(line, sizeof(line), "Mgmt  :%lu", (unsigned long)app->pkt_mgmt);
    canvas_draw_str(canvas, 2, 28, line);
    snprintf(line, sizeof(line), "Data  :%lu", (unsigned long)app->pkt_data);
    canvas_draw_str(canvas, 2, 37, line);
    snprintf(line, sizeof(line), "Beacon:%lu", (unsigned long)app->pkt_beacon);
    canvas_draw_str(canvas, 2, 46, line);
    snprintf(line, sizeof(line), "Deauth:%lu", (unsigned long)app->pkt_deauth);
    canvas_draw_str(canvas, 2, 55, line);

    char ch[16];
    snprintf(ch, sizeof(ch), "CH:%d  OK=stop", app->channel);
    draw_status(canvas, ch);
}

static void draw_evil_twin(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "Evil Twin");

    if(app->net_count == 0) {
        canvas_draw_str(canvas, 4, 25, "No APs — scan first");
        draw_status(canvas, "Back=exit");
        return;
    }

    WifiNetwork* n = &app->networks[app->sub_index];
    canvas_draw_str(canvas, 4, 20, "Cloning:");
    canvas_draw_str(canvas, 4, 30, n->ssid);

    char clients[28];
    snprintf(clients, sizeof(clients), "Clients: %d", app->client_count);
    canvas_draw_str(canvas, 4, 42, clients);

    if(app->running) canvas_draw_str(canvas, 4, 52, "[ ACTIVE - OPEN AP ]");

    draw_status(canvas, app->running ? "OK=stop" : "OK=start  Back=exit");
}

static void draw_sys_info(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "System Info");
    canvas_draw_str(canvas, 2, 19, "Flipper Zero + ESP32-C3");
    canvas_draw_str(canvas, 2, 29, "Role: UI controller");

    char ch_line[28];
    snprintf(ch_line, sizeof(ch_line), "Current CH: %d", app->channel);
    canvas_draw_str(canvas, 2, 39, ch_line);

    char net_line[28];
    snprintf(net_line, sizeof(net_line), "Known APs: %d", app->net_count);
    canvas_draw_str(canvas, 2, 49, net_line);

    draw_status(canvas, "Back=return");
}

static void draw_settings(Canvas* canvas, C3GhostApp* app) {
    draw_title(canvas, "Settings");

    const char* opts[] = { "Channel -", "Channel +", "Back" };
    char ch_val[24];
    snprintf(ch_val, sizeof(ch_val), "Channel: %d", app->channel);
    canvas_draw_str(canvas, 4, 19, ch_val);

    for(int i = 0; i < 3; i++) {
        int y = 28 + i * 11;
        if(i == app->sub_index) {
            draw_selected_row(canvas, y + 8, opts[i]);
        } else {
            draw_normal_row(canvas, y + 8, opts[i]);
        }
    }

    draw_status(canvas, "OK=select  Back=exit");
}

// ──────────────────────────────────────────────────────────
//  Master draw callback (called by GUI thread)
// ──────────────────────────────────────────────────────────
static void c3_ghost_draw_cb(Canvas* canvas, void* ctx) {
    C3GhostApp* app = ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    canvas_clear(canvas);
    canvas_set_color(canvas, ColorBlack);
    canvas_set_font(canvas, FontSecondary);

    switch(app->state) {
    case STATE_SPLASH:      draw_splash(canvas);             break;
    case STATE_MAIN_MENU:   draw_main_menu(canvas, app);     break;
    case STATE_WIFI_SCAN:   draw_wifi_scan(canvas, app);     break;
    case STATE_NET_DETAIL:  draw_net_detail(canvas, app);    break;
    case STATE_ANALYZER:    draw_analyzer(canvas, app);      break;
    case STATE_BEACON_SPAM: draw_beacon_spam(canvas, app);   break;
    case STATE_DEAUTH:      draw_deauth(canvas, app);        break;
    case STATE_PROBE_SNIFF: draw_probe_sniff(canvas, app);   break;
    case STATE_PKT_MONITOR: draw_pkt_monitor(canvas, app);   break;
    case STATE_EVIL_TWIN:   draw_evil_twin(canvas, app);     break;
    case STATE_SYS_INFO:    draw_sys_info(canvas, app);      break;
    case STATE_SETTINGS:    draw_settings(canvas, app);      break;
    }

    furi_mutex_release(app->mutex);
}

// ──────────────────────────────────────────────────────────
//  Input helpers
// ──────────────────────────────────────────────────────────
static void nav_menu(C3GhostApp* app, int delta, int count) {
    app->menu_index = (app->menu_index + count + delta) % count;
}

static void nav_sub(C3GhostApp* app, int delta, int count) {
    if(count <= 0) return;
    app->sub_index = (app->sub_index + count + delta) % count;
}

// Send a scan command and (blocking, simplified) parse results
static void do_wifi_scan(C3GhostApp* app) {
    app->net_count = 0;
    uart_send_cmd(app, "SCAN");

    // Wait up to 8s for scan data lines:
    //   DATA:SSID,BSSID,RSSI,CH,ENC
    uint32_t deadline = furi_get_tick() + furi_ms_to_ticks(8000);
    char line[80];
    while(furi_get_tick() < deadline && app->net_count < MAX_NETWORKS) {
        if(uart_readline(app, line, sizeof(line))) {
            if(strncmp(line, "DATA:", 5) == 0) {
                WifiNetwork* n = &app->networks[app->net_count];
                char enc[4];
                int parsed = sscanf(line + 5, "%32[^,],%17[^,],%d,%hhu,%3s",
                                    n->ssid, n->bssid, &n->rssi, &n->channel, enc);
                if(parsed >= 4) {
                    n->open = (strcmp(enc, "OPN") == 0);
                    app->net_count++;
                }
            } else if(strcmp(line, "OK") == 0) {
                break;
            }
        }
        furi_delay_ms(20);
    }
    app->sub_index = 0;
}

// ──────────────────────────────────────────────────────────
//  Input callback
// ──────────────────────────────────────────────────────────
static bool c3_ghost_input_cb(InputEvent* event, void* ctx) {
    C3GhostApp* app = ctx;
    if(event->type != InputTypeShort && event->type != InputTypeLong) return false;

    furi_mutex_acquire(app->mutex, FuriWaitForever);

    switch(app->state) {

    // ── Main menu ──────────────────────────────────────────
    case STATE_MAIN_MENU:
        if(event->key == InputKeyUp)   nav_menu(app, -1, MAIN_ITEM_COUNT);
        if(event->key == InputKeyDown) nav_menu(app,  1, MAIN_ITEM_COUNT);
        if(event->key == InputKeyOk) {
            app->sub_index = 0;
            app->running   = false;
            switch(app->menu_index) {
            case 0: app->state = STATE_WIFI_SCAN;   break;
            case 1: app->state = STATE_ANALYZER;
                    uart_send_cmd(app, "ANALYZE");   break;
            case 2: app->state = STATE_BEACON_SPAM; break;
            case 3: app->state = STATE_DEAUTH;       break;
            case 4: app->state = STATE_PROBE_SNIFF; break;
            case 5: app->state = STATE_PKT_MONITOR; break;
            case 6: app->state = STATE_EVIL_TWIN;   break;
            case 7: app->state = STATE_SYS_INFO;    break;
            case 8: app->state = STATE_SETTINGS;    break;
            }
        }
        if(event->key == InputKeyBack) {
            furi_mutex_release(app->mutex);
            return false; // exit app
        }
        break;

    // ── WiFi Scan ──────────────────────────────────────────
    case STATE_WIFI_SCAN:
        if(event->key == InputKeyOk) {
            if(app->net_count == 0) {
                do_wifi_scan(app);
            } else {
                app->state = STATE_NET_DETAIL;
            }
        }
        if(event->key == InputKeyUp)   nav_sub(app, -1, app->net_count);
        if(event->key == InputKeyDown) nav_sub(app,  1, app->net_count);
        if(event->key == InputKeyBack) {
            app->state = STATE_MAIN_MENU;
        }
        break;

    // ── Network detail ─────────────────────────────────────
    case STATE_NET_DETAIL:
        if(event->key == InputKeyBack || event->key == InputKeyOk) {
            app->state = STATE_WIFI_SCAN;
        }
        break;

    // ── Analyzer ──────────────────────────────────────────
    case STATE_ANALYZER:
        if(event->key == InputKeyBack) {
            uart_send_cmd(app, "STOP");
            app->state = STATE_MAIN_MENU;
        }
        break;

    // ── Beacon spam ────────────────────────────────────────
    case STATE_BEACON_SPAM:
        if(event->key == InputKeyOk) {
            app->running = !app->running;
            uart_send_cmd(app, app->running ? "BEACON_START" : "BEACON_STOP");
            if(!app->running) app->burst_count = 0;
        }
        if(event->key == InputKeyBack) {
            if(app->running) uart_send_cmd(app, "BEACON_STOP");
            app->running = false;
            app->state   = STATE_MAIN_MENU;
        }
        break;

    // ── Deauth ────────────────────────────────────────────
    case STATE_DEAUTH:
        if(event->key == InputKeyUp)   nav_sub(app, -1, app->net_count);
        if(event->key == InputKeyDown) nav_sub(app,  1, app->net_count);
        if(event->key == InputKeyOk && app->net_count > 0) {
            app->running = !app->running;
            if(app->running) {
                char cmd[64];
                WifiNetwork* n = &app->networks[app->sub_index];
                snprintf(cmd, sizeof(cmd), "DEAUTH:%s:%d",
                         n->bssid, n->channel);
                uart_send_cmd(app, cmd);
                app->frame_count = 0;
            } else {
                uart_send_cmd(app, "STOP");
            }
        }
        if(event->key == InputKeyBack) {
            if(app->running) uart_send_cmd(app, "STOP");
            app->running = false;
            app->state   = STATE_MAIN_MENU;
        }
        break;

    // ── Probe sniff ────────────────────────────────────────
    case STATE_PROBE_SNIFF:
        if(event->key == InputKeyOk) {
            app->running = !app->running;
            uart_send_cmd(app, app->running ? "PROBE_START" : "PROBE_STOP");
            if(!app->running) {
                app->probe_count = 0;
                memset(app->probes, 0, sizeof(app->probes));
            }
        }
        if(event->key == InputKeyBack) {
            if(app->running) uart_send_cmd(app, "PROBE_STOP");
            app->running = false;
            app->state   = STATE_MAIN_MENU;
        }
        break;

    // ── Packet monitor ─────────────────────────────────────
    case STATE_PKT_MONITOR:
        if(event->key == InputKeyOk) {
            app->running = !app->running;
            uart_send_cmd(app, app->running ? "PKT_START" : "PKT_STOP");
            if(!app->running) {
                app->pkt_total = app->pkt_mgmt = app->pkt_data = 0;
                app->pkt_beacon = app->pkt_deauth = 0;
            }
        }
        if(event->key == InputKeyBack) {
            if(app->running) uart_send_cmd(app, "PKT_STOP");
            app->running = false;
            app->state   = STATE_MAIN_MENU;
        }
        break;

    // ── Evil twin ─────────────────────────────────────────
    case STATE_EVIL_TWIN:
        if(event->key == InputKeyUp)   nav_sub(app, -1, app->net_count);
        if(event->key == InputKeyDown) nav_sub(app,  1, app->net_count);
        if(event->key == InputKeyOk && app->net_count > 0) {
            app->running = !app->running;
            if(app->running) {
                char cmd[64];
                WifiNetwork* n = &app->networks[app->sub_index];
                snprintf(cmd, sizeof(cmd), "EVILTWIN:%s:%d",
                         n->ssid, n->channel);
                uart_send_cmd(app, cmd);
                app->client_count = 0;
            } else {
                uart_send_cmd(app, "STOP");
            }
        }
        if(event->key == InputKeyBack) {
            if(app->running) uart_send_cmd(app, "STOP");
            app->running = false;
            app->state   = STATE_MAIN_MENU;
        }
        break;

    // ── Sys info ──────────────────────────────────────────
    case STATE_SYS_INFO:
        if(event->key == InputKeyBack || event->key == InputKeyOk) {
            app->state = STATE_MAIN_MENU;
        }
        break;

    // ── Settings ──────────────────────────────────────────
    case STATE_SETTINGS:
        if(event->key == InputKeyUp)   nav_sub(app, -1, 3);
        if(event->key == InputKeyDown) nav_sub(app,  1, 3);
        if(event->key == InputKeyOk) {
            if(app->sub_index == 0) {
                app->channel = (app->channel > 1) ? app->channel - 1 : 13;
                char cmd[16];
                snprintf(cmd, sizeof(cmd), "SETCH:%d", app->channel);
                uart_send_cmd(app, cmd);
            } else if(app->sub_index == 1) {
                app->channel = (app->channel % 13) + 1;
                char cmd[16];
                snprintf(cmd, sizeof(cmd), "SETCH:%d", app->channel);
                uart_send_cmd(app, cmd);
            } else {
                app->state = STATE_MAIN_MENU;
            }
        }
        if(event->key == InputKeyBack) app->state = STATE_MAIN_MENU;
        break;

    case STATE_SPLASH:
        app->state = STATE_MAIN_MENU;
        break;
    }

    view_port_update(app->view_port);
    furi_mutex_release(app->mutex);
    return true;
}

// ──────────────────────────────────────────────────────────
//  Background worker — polls UART for live data
// ──────────────────────────────────────────────────────────
static int32_t uart_worker(void* ctx) {
    C3GhostApp* app = ctx;
    char line[128];

    while(app->worker_running) {
        if(uart_readline(app, line, sizeof(line))) {
            furi_mutex_acquire(app->mutex, FuriWaitForever);

            // STAT:total,mgmt,data,beacon,deauth
            if(strncmp(line, "STAT:", 5) == 0) {
                sscanf(line + 5, "%lu,%lu,%lu,%lu,%lu",
                       &app->pkt_total, &app->pkt_mgmt, &app->pkt_data,
                       &app->pkt_beacon, &app->pkt_deauth);
            }
            // PROBE:MAC_SHORT,SSID
            else if(strncmp(line, "PROBE:", 6) == 0 && app->probe_count < MAX_PROBES) {
                ProbeRecord* p = &app->probes[app->probe_count];
                sscanf(line + 6, "%11[^,],%32s", p->mac_short, p->ssid);
                app->probe_count++;
            }
            // BURST:count
            else if(strncmp(line, "BURST:", 6) == 0) {
                sscanf(line + 6, "%lu", &app->burst_count);
            }
            // FRAMES:count
            else if(strncmp(line, "FRAMES:", 7) == 0) {
                sscanf(line + 7, "%lu", &app->frame_count);
            }
            // CLIENTS:count
            else if(strncmp(line, "CLIENTS:", 8) == 0) {
                sscanf(line + 8, "%d", &app->client_count);
            }
            // CH:channel  (ESP32 confirming hop)
            else if(strncmp(line, "CH:", 3) == 0) {
                sscanf(line + 3, "%hhu", &app->channel);
            }
            // CHMAP:c1,c2,...,c13  (analyzer channel counts)
            else if(strncmp(line, "CHMAP:", 6) == 0) {
                char* tok = strtok(line + 6, ",");
                for(int c = 1; c <= 13 && tok; c++) {
                    app->ch_count[c] = atoi(tok);
                    tok = strtok(NULL, ",");
                }
            }

            view_port_update(app->view_port);
            furi_mutex_release(app->mutex);
        }
        furi_delay_ms(50);
    }
    return 0;
}

// ──────────────────────────────────────────────────────────
//  Entry point
// ──────────────────────────────────────────────────────────
int32_t c3_ghost_app(void* p) {
    UNUSED(p);

    C3GhostApp* app = c3_ghost_alloc();

    // Show splash briefly
    app->state = STATE_SPLASH;
    view_port_update(app->view_port);
    furi_delay_ms(1500);
    app->state = STATE_MAIN_MENU;
    view_port_update(app->view_port);

    // Start UART worker thread
    app->worker_running = true;
    FuriThread* worker = furi_thread_alloc_ex("C3GhostUART", 1024, uart_worker, app);
    furi_thread_start(worker);

    // Event loop — runs until Back pressed on main menu
    InputEvent event;
    while(furi_message_queue_get(app->event_queue, &event, FuriWaitForever) == FuriStatusOk) {
        if(!c3_ghost_input_cb(&event, app)) break;
    }

    // Clean up
    app->worker_running = false;
    furi_thread_join(worker);
    furi_thread_free(worker);

    c3_ghost_free(app);
    return 0;
}
