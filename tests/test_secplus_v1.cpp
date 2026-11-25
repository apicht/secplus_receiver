/*
 * Host unit tests for secplus_v1.h (the Security+ 1.0 pulse slicer).
 *
 * Build and run from the repository root:
 *   c++ -std=c++17 -Wall -Wextra -o /tmp/test_secplus_v1 tests/test_secplus_v1.cpp && /tmp/test_secplus_v1
 */

#include <cstdio>
#include <vector>

#include "../esphome/components/secplus_receiver/secplus_v1.h"

using namespace esphome::secplus_receiver;

static int failures = 0;
static int checks = 0;

#define CHECK(cond) \
  do { \
    checks++; \
    if (!(cond)) { \
      failures++; \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
  } while (0)

// Made-up payload symbols; every value appears.
static const uint8_t SYMBOLS[V1_PAYLOAD_SYMBOLS] = {0, 1, 2, 2, 1, 0, 0, 0, 1, 1, 2, 0, 2, 1, 1, 2, 2, 0, 1, 0};

// Pulses of one frame as a receiver reports them. `stretch` is added to every
// high and taken from every low, as a receiver with a slow edge would do.
static std::vector<int32_t> frame(int id, int stretch = 0) {
  std::vector<int32_t> p;
  p.push_back(V1_UNIT_US * (id + 1) + stretch);
  for (int k = 0; k < V1_PAYLOAD_SYMBOLS; k++) {
    const int high = V1_UNIT_US * (SYMBOLS[k] + 1);
    p.push_back(-(4 * V1_UNIT_US - high - stretch));
    p.push_back(high + stretch);
  }
  return p;
}

static int slice(const std::vector<int32_t> &p, uint8_t *symbols = nullptr) {
  uint8_t scratch[V1_PAYLOAD_SYMBOLS];
  return v1_slice_frame(p.data(), (int) p.size(), symbols != nullptr ? symbols : scratch);
}

static void test_classify_width() {
  CHECK(v1_classify_width(500) == 0);
  CHECK(v1_classify_width(1000) == 1);
  CHECK(v1_classify_width(1500) == 2);
  // The widest spread measured on real hardware.
  CHECK(v1_classify_width(490) == 0 && v1_classify_width(565) == 0);
  CHECK(v1_classify_width(960) == 1 && v1_classify_width(1065) == 1);
  CHECK(v1_classify_width(1465) == 2 && v1_classify_width(1565) == 2);
  // Edges of the tolerance.
  CHECK(v1_classify_width(500 - V1_TOLERANCE_US) == 0 && v1_classify_width(500 - V1_TOLERANCE_US - 1) == -1);
  CHECK(v1_classify_width(500 + V1_TOLERANCE_US) == 0 && v1_classify_width(500 + V1_TOLERANCE_US + 1) == -1);
  CHECK(v1_classify_width(1500 + V1_TOLERANCE_US) == 2 && v1_classify_width(1500 + V1_TOLERANCE_US + 1) == -1);
  // Between two widths, and the Security+ 2.0 half-bit width.
  CHECK(v1_classify_width(750) == -1 && v1_classify_width(1250) == -1);
  CHECK(v1_classify_width(250) == -1);
  CHECK(v1_classify_width(2000) == -1);
  CHECK(v1_classify_width(0) == -1 && v1_classify_width(-500) == -1);
}

static void test_valid_frames() {
  uint8_t symbols[V1_PAYLOAD_SYMBOLS] = {0};
  CHECK(frame(0).size() == 41);
  CHECK(slice(frame(0), symbols) == 1);
  for (int k = 0; k < V1_PAYLOAD_SYMBOLS; k++) {
    CHECK(symbols[k] == SYMBOLS[k]);
  }
  CHECK(slice(frame(2)) == 2);
  // Highs stretched or shortened at the cost of the lows.
  CHECK(slice(frame(0, 65)) == 1);
  CHECK(slice(frame(2, V1_TOLERANCE_US)) == 2);
  CHECK(slice(frame(0, -V1_TOLERANCE_US)) == 1);
}

static void test_rejects_wrong_length() {
  std::vector<int32_t> p = frame(0);
  p.pop_back();  // last pulse lost, as at the end of a press
  CHECK(slice(p) == 0);

  p = frame(2);
  p.insert(p.begin(), {400, -300});  // noise in front of the frame
  CHECK(p.size() == 43);
  CHECK(slice(p) == 0);

  p = frame(0);
  p.push_back(-500);
  p.push_back(500);
  CHECK(slice(p) == 0);

  CHECK(slice({}) == 0);
  CHECK(slice({500}) == 0);
}

static void test_rejects_bad_timing() {
  CHECK(slice(frame(1)) == 0);  // ID symbol 1 does not exist
  CHECK(slice(frame(0, V1_TOLERANCE_US + 1)) == 0);
  CHECK(slice(frame(2, -V1_TOLERANCE_US - 1)) == 0);

  // One pulse out of tolerance anywhere spoils the frame.
  for (size_t i = 0; i < frame(0).size(); i++) {
    std::vector<int32_t> p = frame(0);
    p[i] = p[i] > 0 ? 750 : -750;
    CHECK(slice(p) == 0);
  }

  // A valid high with a valid low that is not its complement.
  std::vector<int32_t> p = frame(0);
  p[1] = -1000;  // symbol 0 has a 0.5 ms high, so its low must be 1.5 ms
  p[2] = 500;
  CHECK(slice(p) == 0);

  // Wrong polarity: the frame must start high and alternate.
  p = frame(0);
  for (int32_t &pulse : p) {
    pulse = -pulse;
  }
  CHECK(slice(p) == 0);
  p = frame(0);
  p[5] = -p[5];
  CHECK(slice(p) == 0);
}

static void test_rolling_valid() {
  CHECK(v1_rolling_valid(0));
  CHECK(v1_rolling_valid(0xFFFFFFFEu));
  CHECK(!v1_rolling_valid(1));
  CHECK(!v1_rolling_valid(0xFFFFFFFFu));
}

int main() {
  test_classify_width();
  test_valid_frames();
  test_rejects_wrong_length();
  test_rejects_bad_timing();
  test_rolling_valid();

  printf("%d checks, %d failures\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
