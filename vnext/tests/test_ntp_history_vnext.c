#define IANUS_NTP_HISTORY_UNIT_TEST
#include "../adapters/openwrt/ianus_ntp_history_vnext.c"

#include <assert.h>
#include <stdio.h>
#include <unistd.h>

static bool cleared(struct ianus_ntp_history_vnext value)
{
    return value.source == IANUS_NTP_HISTORY_NONE && value.wall_seconds == 0 &&
           value.wall_nanoseconds == 0u && value.observed_mono_ms == 0u;
}

static void transport_cutoffs(void)
{
    int channel[2];
    int peer[2];
    uint64_t start;
    uint64_t end;
    assert(pipe(channel) == 0 && pipe(peer) == 0);
    assert(monotonic_ms(&start) && !await_reply(channel[0], peer[0], start + 10u));
    assert(monotonic_ms(&end) && end >= start + 10u);
    assert(write(channel[1], "x", 1u) == 1 && close(channel[1]) == 0);
    assert(monotonic_ms(&start) && await_reply(channel[0], peer[0], start + 100u));
    assert(write(peer[1], "x", 1u) == 1);
    assert(monotonic_ms(&start) && !await_reply(channel[0], peer[0], start + 100u));
    assert(close(channel[0]) == 0 && close(peer[0]) == 0 && close(peer[1]) == 0);
}

static void wan_ready_request(uint64_t nonce)
{
    unsigned char ack[WAN_READY_ACK_BYTES];
    encode_wan_ready_ack(ack, nonce);
    assert(decode_wan_ready_ack(ack, sizeof(ack), nonce));
    assert(!decode_wan_ready_ack(ack, sizeof(ack), nonce + 1u));
    assert(!decode_wan_ready_ack(ack, sizeof(ack) - 1u, nonce));
    ack[7] = 1u;
    assert(!decode_wan_ready_ack(ack, sizeof(ack), nonce));
    ack[7] = 0u;
    ack[2] = 'R';
    assert(!decode_wan_ready_ack(ack, sizeof(ack), nonce));

    enum wan_ready_state state = WAN_READY_DISABLED;
    assert(!accept_wan_ready(&state, false, false));
    state = WAN_READY_AVAILABLE;
    assert(!accept_wan_ready(&state, true, false) && state == WAN_READY_AVAILABLE);
    assert(accept_wan_ready(&state, false, true) && state == WAN_READY_AVAILABLE);
    assert(accept_wan_ready(&state, false, false) && state == WAN_READY_PENDING);
    assert(accept_wan_ready(&state, false, false) && state == WAN_READY_PENDING);
    assert(take_wan_ready(&state, false, false) && state == WAN_READY_CONSUMED);
    assert(accept_wan_ready(&state, false, false) && !take_wan_ready(&state, false, false));
    assert(!accept_wan_ready(&state, true, false));

    state = WAN_READY_AVAILABLE;
    assert(accept_wan_ready(&state, false, false));
    assert(!take_wan_ready(&state, false, true) && state == WAN_READY_CONSUMED);
    state = WAN_READY_AVAILABLE;
    assert(accept_wan_ready(&state, false, false));
    assert(!take_wan_ready(&state, true, false) && state == WAN_READY_CONSUMED);
    assert(!ianus_ntp_history_vnext_wan_ready(0u));
}

int main(void)
{
    const uint64_t run_nonce = UINT64_C(0x891abcdef1230001);
    unsigned char reply[REPLY_BYTES];
    struct history_event event = {0};
    struct ianus_ntp_history_vnext out;
    struct timespec low = { .tv_sec = 4, .tv_nsec = 990000000L };
    struct timespec high = { .tv_sec = 5, .tv_nsec = 5000000L };
    struct timespec wall = { .tv_sec = 1700000000, .tv_nsec = 50000000L };

    encode_reply(reply, run_nonce, &event);
    assert(!decode_reply(reply, sizeof(reply), run_nonce, 6000u, &out) && cleared(out));
    assert(classify(IANUS_NTP_HISTORY_STEP, 0, 0) == 1);
    assert(classify(IANUS_NTP_HISTORY_STEP, -1, 0) == -1);
    assert(classify(IANUS_NTP_HISTORY_CORRECTION, -1, INT64_MIN) == 0);
    assert(classify(IANUS_NTP_HISTORY_CORRECTION, 0, 0x0040) == 0);
    assert(classify(IANUS_NTP_HISTORY_CORRECTION, 0, 0x1000) == 0);
    assert(classify(IANUS_NTP_HISTORY_CORRECTION, 5, 0) == 0);
    assert(classify(IANUS_NTP_HISTORY_CORRECTION, 6, 0) == -1);
    for (int rc = 0; rc <= 4; ++rc) {
        assert(classify(IANUS_NTP_HISTORY_CORRECTION, rc, 0) == 1);
    }

    assert(record_event(&event, IANUS_NTP_HISTORY_STEP, &low, &wall, &high));
    encode_reply(reply, run_nonce, &event);
    assert(decode_reply(reply, sizeof(reply), run_nonce, 5005u, &out));
    assert(out.source == IANUS_NTP_HISTORY_STEP && out.wall_seconds == 1700000000 &&
           out.wall_nanoseconds == 50000000u && out.observed_mono_ms == 5005u);
    assert(!decode_reply(reply, sizeof(reply) - 1u, run_nonce, 6000u, &out) && cleared(out));
    assert(!decode_reply(reply, sizeof(reply), run_nonce, 5004u, &out) && cleared(out));
    assert(!decode_reply(reply, sizeof(reply), run_nonce + 1u, 6000u, &out) && cleared(out));
    reply[55] = 1u;
    assert(!decode_reply(reply, sizeof(reply), run_nonce, 6000u, &out) && cleared(out));
    reply[55] = 0u;
    reply[7] = 1u;
    assert(!decode_reply(reply, sizeof(reply), run_nonce, 6000u, &out) && cleared(out));

    /* A real wall-clock step backwards can replace same-run history. */
    wall.tv_sec = -2;
    low = high;
    high.tv_nsec += 5000000L;
    assert(record_event(&event, IANUS_NTP_HISTORY_CORRECTION, &low, &wall, &high));
    assert(event.sequence == 2u);
    encode_reply(reply, run_nonce, &event);
    assert(decode_reply(reply, sizeof(reply), run_nonce, 5050u, &out));
    assert(out.source == IANUS_NTP_HISTORY_CORRECTION && out.wall_seconds == -2 &&
           out.observed_mono_ms == 5010u);
    high.tv_nsec = low.tv_nsec;
    assert(!record_event(&event, IANUS_NTP_HISTORY_STEP, &low, &wall, &high));
    high.tv_nsec = 500000000L;
    assert(!record_event(&event, IANUS_NTP_HISTORY_STEP, &low, &wall, &high) && event.sequence == 2u);

    /* A new provider supplies fresh empty history and refuses old correlations. */
    encode_reply(reply, run_nonce + 9u, NULL);
    assert(!decode_reply(reply, sizeof(reply), run_nonce + 9u, 8100u, &out) && cleared(out));
    out.observed_mono_ms = 5010u;
    assert(!ianus_ntp_history_vnext_read(0u, &out) && cleared(out));
    transport_cutoffs();
    wan_ready_request(run_nonce);
    puts("PASS NTP history: confirmation, reset, correlation, read-error and monotonic evidence checks passed");
    return 0;
}
