/*
 * secplus_v1.h
 *
 * Pulse slicer for Security+ 1.0 frames.
 *
 * Like remote_store.h this header has no ESPHome dependencies, so it can be
 * unit-tested on a host machine (see tests/test_secplus_v1.cpp).
 *
 * On the air (OOK), every symbol is 2.0 ms long: a low part followed by a high
 * part. The symbol value is given by the high part:
 *   0  ->  1.5 ms low, 0.5 ms high
 *   1  ->  1.0 ms low, 1.0 ms high
 *   2  ->  0.5 ms low, 1.5 ms high
 * A frame is one ID symbol (0 = frame 1, 2 = frame 2) followed by 20 payload
 * symbols. About 60 ms of silence follows each frame, and a packet is frame 1
 * followed by frame 2.
 *
 * A receiver therefore sees a frame as exactly 41 pulses: the high part of
 * the ID symbol (its low part is the silence before the frame), then 20
 * low/high pairs.
 *
 * The upstream decode_v1() validates nothing: any 40 ternary symbols decode
 * to some code. The checks here are most of what stands between noise and a
 * decoded code, so they are strict: exact pulse count, every pulse within
 * tolerance of a nominal width, and every low part matching its high part.
 */

#pragma once

#include <cstdint>

namespace esphome {
namespace secplus_receiver {

static const int V1_PAYLOAD_SYMBOLS = 20;
static const int V1_FRAME_PULSES = 1 + 2 * V1_PAYLOAD_SYMBOLS;  // 41

static const int V1_UNIT_US = 500;  // pulse widths are 1, 2 or 3 units
// Accepted distance from a nominal width. Measured pulses were all within
// 65 us of nominal; half way between two widths would be 250 us.
static const int V1_TOLERANCE_US = 150;
// A low at least this long is silence between frames, not part of a symbol
// (the longest low inside a frame is 1.5 ms).
static const int V1_GAP_US = 5000;

// Width in microseconds -> 0, 1 or 2 for 0.5, 1.0 or 1.5 ms; -1 for anything else.
inline int v1_classify_width(int32_t us) {
  for (int value = 0; value < 3; value++) {
    const int32_t nominal = V1_UNIT_US * (value + 1);
    if (us >= nominal - V1_TOLERANCE_US && us <= nominal + V1_TOLERANCE_US) {
      return value;
    }
  }
  return -1;
}

// Slice one candidate frame: `n` signed pulse durations in microseconds
// (positive = high, negative = low) with silence before and after.
// Returns 1 or 2 (the frame number) and fills `symbols` with the 20 payload
// symbols, or returns 0 if the pulses are not exactly one valid frame.
inline int v1_slice_frame(const int32_t *pulses, int n, uint8_t *symbols) {
  if (n != V1_FRAME_PULSES || pulses[0] <= 0) {
    return 0;
  }
  const int id = v1_classify_width(pulses[0]);
  if (id != 0 && id != 2) {
    return 0;
  }
  for (int k = 0; k < V1_PAYLOAD_SYMBOLS; k++) {
    const int32_t low = pulses[1 + 2 * k];
    const int32_t high = pulses[2 + 2 * k];
    if (low >= 0 || high <= 0) {
      return 0;
    }
    const int value = v1_classify_width(high);
    // The low part must be the complement of the high part.
    if (value < 0 || v1_classify_width(-low) != 2 - value) {
      return 0;
    }
    symbols[k] = (uint8_t) value;
  }
  return id == 0 ? 1 : 2;
}

// The lowest bit of a 1.0 rolling code is never transmitted, so a genuine
// packet always decodes to an even value. Symbols that decode to an odd one
// (possible because 20 ternary digits hold more than 31 bits) are not a
// packet any transmitter sends.
inline bool v1_rolling_valid(uint32_t rolling) { return (rolling & 1u) == 0; }

}  // namespace secplus_receiver
}  // namespace esphome
