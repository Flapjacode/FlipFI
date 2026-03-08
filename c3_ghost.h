#pragma once

// ============================================================
//  C3 GHOST — Flipper Zero App — Header
// ============================================================

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_serial.h>
#include <gui/gui.h>
#include <gui/view_port.h>
#include <input/input.h>
#include <notification/notification.h>
#include <stdint.h>
#include <stdbool.h>

// ──────────────────────────────────────────────────────────
//  Limits
// ──────────────────────────────────────────────────────────
#define MAX_NETWORKS  20
#define MAX_PROBES    30

// ──────────────────────────────────────────────────────────
//  App states (maps 1-to-1 with original ESP32 State enum)
// ──────────────────────────────────────────────────────────
typedef enum {
    STATE_SPLASH,
    STATE_MAIN_MENU,
    STATE_WIFI_SCAN,
    STATE_NET_DETAIL,
    STATE_ANALYZER,
    STATE_BEACON_SPAM,
    STATE_DEAUTH,
    STATE_PROBE_SNIFF,
    STATE_PKT_MONITOR,
    STATE_EVIL_TWIN,
    STATE_SYS_INFO,
    STATE_SETTINGS,
} AppState;

// ──────────────────────────────────────────────────────────
//  Data structures (mirror ESP32 structs, BSSID as string)
// ──────────────────────────────────────────────────────────
typedef struct {
    char    ssid[33];
    char    bssid[18];   // "AA:BB:CC:DD:EE:FF"
    int16_t rssi;
    uint8_t channel;
    bool    open;        // true = OPEN, false = encrypted
} WifiNetwork;

typedef struct {
    char mac_short[12];  // "AA:BB..FF" abbreviated
    char ssid[33];       // probed SSID or empty = (any)
    int8_t rssi;
} ProbeRecord;

// ──────────────────────────────────────────────────────────
//  Main app context
// ──────────────────────────────────────────────────────────
typedef struct {
    // GUI
    Gui*           gui;
    ViewPort*      view_port;
    FuriMessageQueue* event_queue;
    FuriMutex*     mutex;
    NotificationApp* notifications;

    // Navigation
    AppState state;
    int      menu_index;
    int      sub_index;

    // WiFi data
    WifiNetwork networks[MAX_NETWORKS];
    int         net_count;
    int         ch_count[15];   // channel 1-13 usage counts

    // Probe data
    ProbeRecord probes[MAX_PROBES];
    int         probe_count;

    // Live counters (filled from UART)
    uint32_t pkt_total;
    uint32_t pkt_mgmt;
    uint32_t pkt_data;
    uint32_t pkt_beacon;
    uint32_t pkt_probe;
    uint32_t pkt_deauth;
    uint32_t burst_count;
    uint32_t frame_count;
    int      client_count;

    // State flags
    bool     running;
    uint8_t  channel;

    // UART worker
    bool     worker_running;

    // Status line (unused in current renderer, kept for future)
    char status_line[48];
} C3GhostApp;

// ──────────────────────────────────────────────────────────
//  Public API
// ──────────────────────────────────────────────────────────
C3GhostApp* c3_ghost_alloc(void);
void        c3_ghost_free(C3GhostApp* app);
void        uart_send_cmd(C3GhostApp* app, const char* cmd);
bool        uart_readline(C3GhostApp* app, char* out, size_t maxlen);

// Flipper app entry point (registered in application.fam)
int32_t c3_ghost_app(void* p);
