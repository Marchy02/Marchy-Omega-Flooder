// Unit tests for Omega Flooder pure helper functions.
//
// We compile the whole tool with -DOMEGA_TEST_BUILD, which excludes main() and
// all the hardware/socket/thread code, leaving the pure, testable helpers:
//   parse_mac, mac_str, mac_equal, mac_is_broadcast, stamp_mgmt_addrs,
//   parse_rsn_capabilities, parse_allowlist_line, allowlist_permits.
// No hardware or root is required to run these.

#include <stdio.h>
#include <string.h>

// OMEGA_TEST_BUILD is defined by the Makefile's test target (-DOMEGA_TEST_BUILD)
// so that omega_flooder.c excludes main() and the hardware/socket/thread code.
#ifndef OMEGA_TEST_BUILD
#define OMEGA_TEST_BUILD
#endif
#include "../omega_flooder.c"

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, msg) do {                                  \
    g_checks++;                                                 \
    if (!(cond)) {                                              \
        g_failures++;                                           \
        printf("  [FAIL] %s (%s:%d)\n", (msg), __FILE__, __LINE__); \
    }                                                          \
} while (0)

// ---------------------------------------------------------------------------
static void test_parse_mac(void) {
    printf("test_parse_mac\n");
    unsigned char m[6];
    CHECK(parse_mac("aa:bb:cc:dd:ee:ff", m) == 1, "valid lowercase parses");
    CHECK(m[0] == 0xaa && m[1] == 0xbb && m[2] == 0xcc &&
          m[3] == 0xdd && m[4] == 0xee && m[5] == 0xff, "bytes correct");
    CHECK(parse_mac("00:11:22:33:44:55", m) == 1, "valid parses");
    CHECK(m[0] == 0x00 && m[5] == 0x55, "first/last byte correct");
    CHECK(parse_mac("AA:BB:CC:DD:EE:FF", m) == 1, "uppercase parses");
    CHECK(m[0] == 0xaa, "uppercase hex value correct");
    CHECK(parse_mac("not a mac", m) == 0, "garbage rejected");
    CHECK(parse_mac("aa:bb:cc", m) == 0, "too short rejected");
}

static void test_mac_str(void) {
    printf("test_mac_str\n");
    unsigned char m[6] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01};
    char buf[32];
    mac_str(m, buf);
    CHECK(strcmp(buf, "de:ad:be:ef:00:01") == 0, "formats correctly");

    // Round-trip parse_mac -> mac_str.
    unsigned char m2[6];
    char buf2[32];
    CHECK(parse_mac("12:34:56:78:9a:bc", m2) == 1, "roundtrip parse");
    mac_str(m2, buf2);
    CHECK(strcmp(buf2, "12:34:56:78:9a:bc") == 0, "roundtrip format");
}

static void test_mac_helpers(void) {
    printf("test_mac_helpers\n");
    unsigned char a[6] = {1,2,3,4,5,6};
    unsigned char b[6] = {1,2,3,4,5,6};
    unsigned char c[6] = {1,2,3,4,5,7};
    unsigned char bc[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
    CHECK(mac_equal(a, b) == 1, "equal macs");
    CHECK(mac_equal(a, c) == 0, "unequal macs");
    CHECK(mac_is_broadcast(bc) == 1, "broadcast detected");
    CHECK(mac_is_broadcast(a) == 0, "unicast not broadcast");
}

static void test_stamp_mgmt_addrs(void) {
    printf("test_stamp_mgmt_addrs\n");
    unsigned char bssid[6]  = {0xaa,0xaa,0xaa,0xaa,0xaa,0xaa};
    unsigned char client[6] = {0xcc,0xcc,0xcc,0xcc,0xcc,0xcc};

    // Build a 26-byte deauth-like wlan frame (fc+dur+3addr+seq+reason).
    unsigned char wlan[26];
    memset(wlan, 0, sizeof(wlan));
    wlan[0] = 0xc0;  // deauth subtype

    // AP -> client: addr1=client, addr2=bssid, addr3=bssid.
    CHECK(stamp_mgmt_addrs(wlan, sizeof(wlan), bssid, client,
                           DIR_AP_TO_CLIENT, 7) == 0, "ap->client returns ok");
    CHECK(memcmp(wlan + 4,  client, 6) == 0, "ap->client addr1=client");
    CHECK(memcmp(wlan + 10, bssid,  6) == 0, "ap->client addr2=bssid");
    CHECK(memcmp(wlan + 16, bssid,  6) == 0, "ap->client addr3=bssid");
    CHECK(wlan[24] == 7, "reason code written");

    // client -> AP: addr1=bssid, addr2=client, addr3=bssid.
    memset(wlan, 0, sizeof(wlan));
    wlan[0] = 0xc0;
    CHECK(stamp_mgmt_addrs(wlan, sizeof(wlan), bssid, client,
                           DIR_CLIENT_TO_AP, 7) == 0, "client->ap returns ok");
    CHECK(memcmp(wlan + 4,  bssid,  6) == 0, "client->ap addr1=bssid");
    CHECK(memcmp(wlan + 10, client, 6) == 0, "client->ap addr2=client");
    CHECK(memcmp(wlan + 16, bssid,  6) == 0, "client->ap addr3=bssid");

    // Defensive: bad/short input.
    CHECK(stamp_mgmt_addrs(NULL, 26, bssid, client, DIR_AP_TO_CLIENT, 7) == -1,
          "null wlan rejected");
    CHECK(stamp_mgmt_addrs(wlan, 4, bssid, client, DIR_AP_TO_CLIENT, 7) == -1,
          "too-short frame rejected");
}

static void test_rsn_capabilities(void) {
    printf("test_rsn_capabilities\n");
    int mfpc, mfpr;

    // Minimal RSN IE contents: version(2) group(4) pwcount(2)+1 pw(4)
    // akmcount(2)+1 akm(4) rsncaps(2). Build it explicitly.
    // RSN capabilities low byte: bit6=MFPR, bit7=MFPC.
    unsigned char base[] = {
        0x01, 0x00,                   // version 1
        0x00, 0x0f, 0xac, 0x04,       // group cipher (CCMP)
        0x01, 0x00,                   // pairwise count = 1
        0x00, 0x0f, 0xac, 0x04,       // pairwise CCMP
        0x01, 0x00,                   // akm count = 1
        0x00, 0x0f, 0xac, 0x02,       // akm PSK
        0x00, 0x00                    // RSN capabilities (placeholder)
    };
    int len = (int)sizeof(base);

    // No PMF.
    base[len - 2] = 0x00;
    CHECK(parse_rsn_capabilities(base, len, &mfpc, &mfpr) == 0, "parse ok (none)");
    CHECK(mfpc == 0 && mfpr == 0, "PMF none");

    // PMF capable only (bit7 = 0x80).
    base[len - 2] = 0x80;
    CHECK(parse_rsn_capabilities(base, len, &mfpc, &mfpr) == 0, "parse ok (cap)");
    CHECK(mfpc == 1 && mfpr == 0, "PMF capable, not required");

    // PMF required (bit6=0x40) + capable (bit7=0x80) = 0xC0.
    base[len - 2] = 0xC0;
    CHECK(parse_rsn_capabilities(base, len, &mfpc, &mfpr) == 0, "parse ok (req)");
    CHECK(mfpc == 1 && mfpr == 1, "PMF capable + required");

    // Truncated IE (no capabilities field present) -> -1, flags cleared.
    CHECK(parse_rsn_capabilities(base, len - 2, &mfpc, &mfpr) == -1,
          "truncated rejected");
    CHECK(mfpc == 0 && mfpr == 0, "flags cleared on failure");

    // Bogus pairwise count must not over-read.
    unsigned char bogus[] = {
        0x01, 0x00, 0x00,0x0f,0xac,0x04,
        0xff, 0xff   // pairwise count = 65535
    };
    CHECK(parse_rsn_capabilities(bogus, (int)sizeof(bogus), &mfpc, &mfpr) == -1,
          "oversized count rejected (no OOB)");

    // Null / tiny input.
    CHECK(parse_rsn_capabilities(NULL, 10, &mfpc, &mfpr) == -1, "null rejected");
    CHECK(parse_rsn_capabilities(base, 1, &mfpc, &mfpr) == -1, "len<2 rejected");
}

static void test_allowlist_parser(void) {
    printf("test_allowlist_parser\n");
    unsigned char m[6];

    CHECK(parse_allowlist_line("aa:bb:cc:dd:ee:ff", m) == 1, "plain mac");
    CHECK(m[0] == 0xaa && m[5] == 0xff, "plain mac value");
    CHECK(parse_allowlist_line("  11:22:33:44:55:66  ", m) == 1, "whitespace trimmed");
    CHECK(m[0] == 0x11, "trimmed value");
    CHECK(parse_allowlist_line("aa:bb:cc:dd:ee:ff  # my AP", m) == 1, "inline comment");
    CHECK(m[0] == 0xaa, "inline comment value");
    CHECK(parse_allowlist_line("# whole line comment", m) == 0, "comment skipped");
    CHECK(parse_allowlist_line("   ", m) == 0, "blank skipped");
    CHECK(parse_allowlist_line("", m) == 0, "empty skipped");
    CHECK(parse_allowlist_line("garbage", m) == 0, "garbage skipped");
}

static void test_allowlist_permits(void) {
    printf("test_allowlist_permits\n");
    unsigned char x[6] = {0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    unsigned char y[6] = {0x11,0x22,0x33,0x44,0x55,0x66};

    // No allowlist active -> everything permitted.
    g_allowlist_active = 0;
    g_num_allowlist = 0;
    CHECK(allowlist_permits(x) == 1, "inactive permits all");

    // Active with one entry.
    g_allowlist_active = 1;
    memcpy(g_allowlist[0], x, 6);
    g_num_allowlist = 1;
    CHECK(allowlist_permits(x) == 1, "listed permitted");
    CHECK(allowlist_permits(y) == 0, "unlisted rejected");

    // Reset global state to avoid affecting other tests.
    g_allowlist_active = 0;
    g_num_allowlist = 0;
}

// ---------------------------------------------------------------------------
// radiotap_signal_dbm: walks attacker-controlled over-the-air bytes. Verify it
// extracts the dBm field across field-presence permutations, follows the
// extended-present (bit31) chain, and never reads past the supplied length.
static void test_radiotap_signal_dbm(void) {
    printf("test_radiotap_signal_dbm\n");
    int dbm;

    // Header too short for even the present bitmap.
    unsigned char tiny[] = { 0x00, 0x00, 0x04, 0x00 };
    CHECK(radiotap_signal_dbm(tiny, (int)sizeof(tiny), &dbm) == 0, "cap<8 rejected");

    // present = dBm signal only (bit5). Layout: 8 hdr + 1 dBm byte. rt_len=9.
    unsigned char only_sig[] = {
        0x00, 0x00, 0x09, 0x00,             // version,pad, len=9
        0x20, 0x00, 0x00, 0x00,             // present: bit5 (0x20)
        (unsigned char)-42                  // dBm signal = -42
    };
    dbm = 0;
    CHECK(radiotap_signal_dbm(only_sig, (int)sizeof(only_sig), &dbm) == 1, "sig-only parses");
    CHECK(dbm == -42, "sig-only value");

    // Full permutation up to dBm: TSFT(b0)+Flags(b1)+Rate(b2)+Channel(b3)+
    // FHSS(b4)+dBm(b5). present low byte = 0x3f.
    // off after 8-hdr: TSFT align8 -> off=8, +8 =16; Flags +1=17; Rate +1=18;
    // Channel align2 -> 18, +4=22; FHSS align2 ->22, +2=24; dBm at off=24.
    unsigned char full[25];
    memset(full, 0, sizeof(full));
    full[2] = 25; full[3] = 0;             // rt_len = 25
    full[4] = 0x3f;                         // present bits 0..5
    full[24] = (unsigned char)-70;         // dBm at computed offset
    dbm = 0;
    CHECK(radiotap_signal_dbm(full, (int)sizeof(full), &dbm) == 1, "full perm parses");
    CHECK(dbm == -70, "full perm value");

    // Extended present chain: bit31 set in first word, real present in 2nd word.
    // hdr(8) + extra present word(4) = off 12, then dBm at 12 (bit5 in 2nd word).
    unsigned char ext[] = {
        0x00, 0x00, 0x0d, 0x00,             // len = 13
        0x00, 0x00, 0x00, 0x80,             // present[0]: bit31 (chain), no fields
        0x20, 0x00, 0x00, 0x00,             // present[1]: bit5 -> but only present[0] flags fields
        (unsigned char)-55                  // byte at off=12
    };
    // NOTE: only present[0] (the first word) selects fields per radiotap spec;
    // present[0] here selects no fields, so dBm is absent -> returns 0.
    CHECK(radiotap_signal_dbm(ext, (int)sizeof(ext), &dbm) == 0, "chain w/o bit5 in word0 -> absent");

    // Truncated: present claims dBm (bit5) but rt_len leaves no room for it.
    unsigned char trunc[] = {
        0x00, 0x00, 0x08, 0x00,             // len = 8 (no field bytes)
        0x20, 0x00, 0x00, 0x00              // present: bit5, but nothing follows
    };
    CHECK(radiotap_signal_dbm(trunc, (int)sizeof(trunc), &dbm) == 0, "truncated dBm rejected");

    // Truncated extended chain: bit31 set but no room for the next word.
    unsigned char trunc_chain[] = {
        0x00, 0x00, 0x08, 0x00,             // len = 8
        0x00, 0x00, 0x00, 0x80              // present: bit31, no following word
    };
    CHECK(radiotap_signal_dbm(trunc_chain, (int)sizeof(trunc_chain), &dbm) == 0,
          "truncated chain rejected");

    // rt_len larger than cap must be rejected (no read past cap).
    unsigned char badlen[] = {
        0x00, 0x00, 0xff, 0x00,             // len = 255 > cap
        0x20, 0x00, 0x00, 0x00, 0x00
    };
    CHECK(radiotap_signal_dbm(badlen, (int)sizeof(badlen), &dbm) == 0, "rt_len>cap rejected");
}

// ---------------------------------------------------------------------------
// parse_beacon_rsn / parse_beacon_channel: IE walkers over attacker bytes.
// Reset the relevant globals, then assert correct extraction and no OOB on
// malformed IEs (declared length overrunning the capture, id=48 at the end).
static void test_beacon_parsers(void) {
    printf("test_beacon_parsers\n");

    // Build a body: 12B fixed fields, then DS-Param(id=3) chan=6, then RSN(id=48)
    // with MFPR+MFPC capabilities (0xC0).
    unsigned char body[64];
    memset(body, 0, sizeof(body));
    int p = 12;
    body[p++] = 3; body[p++] = 1; body[p++] = 6;          // DS Param Set, chan 6
    body[p++] = 48; body[p++] = 20;                        // RSN IE, len 20
    unsigned char rsn[] = {
        0x01, 0x00, 0x00,0x0f,0xac,0x04, 0x01,0x00, 0x00,0x0f,0xac,0x04,
        0x01,0x00, 0x00,0x0f,0xac,0x02, 0xC0, 0x00       // caps 0xC0
    };
    memcpy(body + p, rsn, sizeof(rsn));
    p += (int)sizeof(rsn);
    int body_len = p;

    // Channel parser.
    CHECK(parse_beacon_channel(body, body_len) == 6, "DS-Param channel parsed");
    CHECK(parse_beacon_channel(body, 12) == 0, "no IEs -> channel 0");

    // RSN parser updates intel slot 0.
    g_num_discovered = 0;
    g_allowlist_active = 0; g_num_allowlist = 0;
    memset(&g_intel[0], 0, sizeof(g_intel[0]));
    parse_beacon_rsn(0, body, body_len);
    CHECK(g_intel[0].rsn_seen == 1, "rsn_seen set");
    CHECK(g_intel[0].pmf_capable == 1 && g_intel[0].pmf_required == 1, "PMF flags from beacon");

    // idx<0 is a no-op (no crash, no write).
    parse_beacon_rsn(-1, body, body_len);
    CHECK(1, "negative idx is a safe no-op");

    // Malformed: an IE whose declared length overruns the capture must be
    // ignored (loop breaks) with no OOB read.
    unsigned char over[20];
    memset(over, 0, sizeof(over));
    over[12] = 48; over[13] = 200;  // RSN IE claims 200 bytes, only ~6 present
    memset(&g_intel[0], 0, sizeof(g_intel[0]));
    parse_beacon_rsn(0, over, (int)sizeof(over));
    CHECK(g_intel[0].rsn_seen == 0, "overrunning IE ignored (no OOB)");
    CHECK(parse_beacon_channel(over, (int)sizeof(over)) == 0, "overrunning IE: channel 0");

    // id=48 with zero declared length at the very end: header fits, contents
    // empty -> parse_rsn_capabilities fails gracefully, rsn_seen still set.
    unsigned char endrsn[16];
    memset(endrsn, 0, sizeof(endrsn));
    endrsn[12] = 48; endrsn[13] = 0;  // RSN IE, len 0, at end
    memset(&g_intel[0], 0, sizeof(g_intel[0]));
    parse_beacon_rsn(0, endrsn, 14);  // exactly header, no contents
    CHECK(g_intel[0].rsn_seen == 1, "empty RSN IE at end seen, no OOB");
}

// ---------------------------------------------------------------------------
// intel_index_for / intel_add_client: BSSID/client table management.
static void test_intel_table(void) {
    printf("test_intel_table\n");
    unsigned char ap1[6] = {0xaa,0,0,0,0,0x01};
    unsigned char ap2[6] = {0xaa,0,0,0,0,0x02};
    unsigned char cl1[6] = {0xcc,0,0,0,0,0x01};
    unsigned char bc[6]  = {0xff,0xff,0xff,0xff,0xff,0xff};

    g_num_discovered = 0;
    g_allowlist_active = 0; g_num_allowlist = 0;

    int i1 = intel_index_for(ap1);
    CHECK(i1 == 0, "first BSSID -> slot 0");
    CHECK(intel_index_for(ap1) == 0, "same BSSID -> same slot (dedup)");
    int i2 = intel_index_for(ap2);
    CHECK(i2 == 1, "second BSSID -> slot 1");
    CHECK(g_num_discovered == 2, "two BSSIDs tracked");

    intel_add_client(i1, cl1);
    CHECK(g_intel[i1].num_clients == 1, "client added");
    intel_add_client(i1, cl1);
    CHECK(g_intel[i1].num_clients == 1, "duplicate client not re-added");
    intel_add_client(i1, bc);
    CHECK(g_intel[i1].num_clients == 1, "broadcast not added as client");
    intel_add_client(-1, cl1);  // safe no-op
    CHECK(1, "negative idx add is a safe no-op");

    // Allowlist scoping rejects out-of-scope BSSIDs.
    g_num_discovered = 0;
    g_allowlist_active = 1;
    memcpy(g_allowlist[0], ap1, 6);
    g_num_allowlist = 1;
    CHECK(intel_index_for(ap1) == 0, "in-allowlist BSSID accepted");
    CHECK(intel_index_for(ap2) == -1, "out-of-allowlist BSSID rejected");

    // Reset shared globals for any later tests.
    g_num_discovered = 0;
    g_allowlist_active = 0; g_num_allowlist = 0;
}

int main(void) {
    printf("=== Omega Flooder unit tests ===\n");
    test_parse_mac();
    test_mac_str();
    test_mac_helpers();
    test_stamp_mgmt_addrs();
    test_rsn_capabilities();
    test_allowlist_parser();
    test_allowlist_permits();
    test_radiotap_signal_dbm();
    test_beacon_parsers();
    test_intel_table();

    printf("\n%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("ALL TESTS PASSED\n");
        return 0;
    }
    printf("TESTS FAILED\n");
    return 1;
}
