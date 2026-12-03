/*
 * host_harness.h
 *
 * Test-only glue for running secplus_receiver on ESPHome's native `host`
 * platform (see secplus_host.yaml). It is pulled in through
 * `esphome: includes:` and is never part of a real firmware build.
 *
 * It provides two things:
 *   1. No-op bodies for RemoteReceiverComponent, which has no implementation
 *      on the host platform (there is no radio to read).
 *   2. secplus_test_press(), which builds a real Security+ 2.0 transmission
 *      with the upstream encoder and feeds its pulse timings into the
 *      component exactly as remote_receiver would.
 *   3. secplus_test_inject_v1(), which does the same for Security+ 1.0.
 */

#pragma once

#ifdef USE_HOST

#include <cstdint>
#include <string>
#include <vector>

#include "esphome/components/remote_base/remote_base.h"
#include "esphome/components/remote_receiver/remote_receiver.h"
#include "esphome/components/secplus_receiver/secplus_receiver.h"
#include "esphome/core/log.h"

extern "C" {
#include "esphome/components/secplus_receiver/secplus.h"
}

namespace esphome {
namespace remote_receiver {

void RemoteReceiverComponent::setup() {}
void RemoteReceiverComponent::dump_config() {}
void RemoteReceiverComponent::loop() {}

}  // namespace remote_receiver
}  // namespace esphome

namespace secplus_test {

static const int HALF_BIT_US = 250;   // 4000 baud
static const int GAP_US = 60000;      // silence between packets

// Append one data bit, Manchester encoded: 0 -> high,low  1 -> low,high.
inline void push_bit(std::vector<uint8_t> &levels, int bit) {
  levels.push_back(bit ? 0 : 1);
  levels.push_back(bit ? 1 : 0);
}

// One over-the-air packet: 20-bit preamble, 2-bit frame ID, then a 40-bit
// payload (remote) or a 64-bit payload (keypad).
inline void push_packet(std::vector<uint8_t> &levels, int frame_id, const uint8_t *payload, int payload_bits) {
  for (int i = 0; i < 16; i++) {
    push_bit(levels, 0);
  }
  for (int i = 0; i < 4; i++) {
    push_bit(levels, 1);
  }
  push_bit(levels, 0);
  push_bit(levels, frame_id);
  for (int i = 0; i < payload_bits; i++) {
    push_bit(levels, (payload[i >> 3] >> (7 - (i & 7))) & 1);
  }
}

// Convert half-bit levels into signed pulse durations (positive = high,
// negative = low) followed by a long low gap. With gap = false the pulses
// simply stop, as they do when a receive burst ends.
inline void push_timings(esphome::remote_base::RawTimings &raw, const std::vector<uint8_t> &levels,
                         bool gap = true) {
  size_t i = 0;
  while (i < levels.size()) {
    size_t run = 1;
    while (i + run < levels.size() && levels[i + run] == levels[i]) {
      run++;
    }
    int32_t dur = (int32_t) run * HALF_BIT_US;
    raw.push_back(levels[i] ? dur : -dur);
    i += run;
  }
  if (!gap) {
    // The receiver never reports the trailing low: it is part of the silence.
    if (!raw.empty() && raw.back() < 0) {
      raw.pop_back();
    }
    return;
  }
  if (!raw.empty() && raw.back() < 0) {
    raw.back() -= GAP_US;
  } else {
    raw.push_back(-GAP_US);
  }
}

}  // namespace secplus_test

// Simulate one button press. Like a real remote, the packet pair is sent
// twice, which also exercises the component's duplicate filter.
// With pin >= 0 the press is a keypad entry instead: a 64-bit frame carrying
// that PIN.
inline void secplus_test_press(esphome::secplus_receiver::SecplusReceiverComponent *rx, uint64_t fixed,
                               uint32_t rolling, int pin = -1) {
  uint8_t packet1[8] = {0};
  uint8_t packet2[8] = {0};
  const uint8_t frame_type = pin >= 0 ? 1 : 0;
  const int payload_bits = frame_type ? 64 : 40;
  // Keypad data: PIN low byte in bits 31..24, high byte in bits 23..16.
  const uint32_t data = pin >= 0 ? (((uint32_t) pin & 0xff) << 24) | ((((uint32_t) pin >> 8) & 0xff) << 16) : 0;
  if (encode_v2(rolling, fixed, data, frame_type, packet1, packet2) < 0) {
    ESP_LOGE("secplus_test", "encode_v2 failed for fixed=%llu rolling=%u", (unsigned long long) fixed,
             (unsigned) rolling);
    return;
  }

  esphome::remote_base::RawTimings raw;
  for (int repeat = 0; repeat < 2; repeat++) {
    std::vector<uint8_t> levels;
    secplus_test::push_packet(levels, 0, packet1, payload_bits);
    secplus_test::push_timings(raw, levels);
    levels.clear();
    secplus_test::push_packet(levels, 1, packet2, payload_bits);
    secplus_test::push_timings(raw, levels);
  }

  rx->on_receive(esphome::remote_base::RemoteReceiveData(raw, 25, esphome::remote_base::TOLERANCE_MODE_PERCENTAGE));
}

// Inject hand-picked frames of one transmission as a single receive burst,
// to exercise the decoder's frame pairing. `frames` is a sequence of:
//   '1'  frame 1            '2'  frame 2
//   't'  frame 2 cut short (20 of its 40 payload bits)
//   'x'  (last character only) end the burst with no trailing gap
inline void secplus_test_inject(esphome::secplus_receiver::SecplusReceiverComponent *rx, uint64_t fixed,
                                uint32_t rolling, const std::string &frames) {
  uint8_t packet1[8] = {0};
  uint8_t packet2[8] = {0};
  if (encode_v2(rolling, fixed, 0, 0, packet1, packet2) < 0) {
    ESP_LOGE("secplus_test", "encode_v2 failed for fixed=%llu rolling=%u", (unsigned long long) fixed,
             (unsigned) rolling);
    return;
  }
  const bool no_gap = !frames.empty() && frames.back() == 'x';
  const size_t count = no_gap ? frames.size() - 1 : frames.size();

  esphome::remote_base::RawTimings raw;
  for (size_t i = 0; i < count; i++) {
    std::vector<uint8_t> levels;
    switch (frames[i]) {
      case '1':
        secplus_test::push_packet(levels, 0, packet1, 40);
        break;
      case '2':
        secplus_test::push_packet(levels, 1, packet2, 40);
        break;
      case 't':
        secplus_test::push_packet(levels, 1, packet2, 20);
        break;
      default:
        ESP_LOGE("secplus_test", "unknown frame token '%c'", frames[i]);
        return;
    }
    secplus_test::push_timings(raw, levels, !(no_gap && i + 1 == count));
  }
  rx->on_receive(esphome::remote_base::RemoteReceiveData(raw, 25, esphome::remote_base::TOLERANCE_MODE_PERCENTAGE));
}

// ── Security+ 1.0 ────────────────────────────────────────────────────────────

namespace secplus_test {

static const int V1_UNIT_US = 500;  // pulse widths are 0.5, 1.0 and 1.5 ms

// One frame as remote_receiver reports it: the high part of the ID symbol
// (0 = frame 1, 2 = frame 2), then a low/high pair per payload symbol.
// `stretch` microseconds are added to every high and taken from every low.
inline void push_v1_frame(esphome::remote_base::RawTimings &raw, int id, const uint8_t *symbols, int stretch) {
  raw.push_back(V1_UNIT_US * (id + 1) + stretch);
  for (int k = 0; k < 20; k++) {
    const int high = V1_UNIT_US * (symbols[k] + 1);
    raw.push_back(-(4 * V1_UNIT_US - high - stretch));
    raw.push_back(high + stretch);
  }
}

}  // namespace secplus_test

// Inject Security+ 1.0 frames of one transmission. `frames` is a sequence of:
//   '1'  frame 1            '2'  frame 2
//   't'  frame 2 with its last pulse missing (40 pulses)
//   'n'  frame 1 with two noise pulses in front (43 pulses); 'N' the same for frame 2
//   'b'  frame 2 with one pulse of 0.75 ms, which is no valid width
//   'o'  frame 1 changed so that the pair decodes to an odd rolling code,
//        which no transmitter sends; 'O' the same for frame 2
//   '|'  end of a receive burst: what came before is delivered on its own,
//        the way remote_receiver delivers a real 1.0 frame
//   ' '  60 ms of silence inside a burst, as seen when the receiver's idle
//        time is longer than the silence between frames
// A real press is "1|2|1|2|...".
inline void secplus_test_inject_v1(esphome::secplus_receiver::SecplusReceiverComponent *rx, uint32_t fixed,
                                   uint32_t rolling, const std::string &frames, int stretch = 0) {
  uint8_t symbols1[20] = {0};
  uint8_t symbols2[20] = {0};
  if (encode_v1(rolling, fixed, symbols1, symbols2) < 0) {
    ESP_LOGE("secplus_test", "encode_v1 failed for fixed=%u rolling=%u", (unsigned) fixed, (unsigned) rolling);
    return;
  }
  // The rolling code is in the even symbols. All of them at 2 is the largest
  // 20-digit ternary number, which is above 2^31 and so decodes to an odd
  // rolling code.
  uint8_t odd1[20];
  uint8_t odd2[20];
  for (int k = 0; k < 20; k++) {
    odd1[k] = (k % 2 == 0) ? 2 : symbols1[k];
    odd2[k] = (k % 2 == 0) ? 2 : symbols2[k];
  }

  esphome::remote_base::RawTimings raw;
  auto deliver = [&]() {
    if (!raw.empty()) {
      rx->on_receive(
          esphome::remote_base::RemoteReceiveData(raw, 25, esphome::remote_base::TOLERANCE_MODE_PERCENTAGE));
      raw.clear();
    }
  };
  for (char token : frames) {
    switch (token) {
      case '1':
        secplus_test::push_v1_frame(raw, 0, symbols1, stretch);
        break;
      case '2':
        secplus_test::push_v1_frame(raw, 2, symbols2, stretch);
        break;
      case 't':
        secplus_test::push_v1_frame(raw, 2, symbols2, stretch);
        raw.pop_back();
        break;
      case 'n':
      case 'N':
        raw.push_back(400);
        raw.push_back(-300);
        if (token == 'n') {
          secplus_test::push_v1_frame(raw, 0, symbols1, stretch);
        } else {
          secplus_test::push_v1_frame(raw, 2, symbols2, stretch);
        }
        break;
      case 'b':
        secplus_test::push_v1_frame(raw, 2, symbols2, stretch);
        raw[raw.size() - 11] = 750;  // a high in the middle of the frame
        break;
      case 'o':
        secplus_test::push_v1_frame(raw, 0, odd1, stretch);
        break;
      case 'O':
        secplus_test::push_v1_frame(raw, 2, odd2, stretch);
        break;
      case ' ':
        raw.push_back(-secplus_test::GAP_US);
        break;
      case '|':
        deliver();
        break;
      default:
        ESP_LOGE("secplus_test", "unknown 1.0 frame token '%c'", token);
        return;
    }
  }
  deliver();
}

#endif  // USE_HOST
