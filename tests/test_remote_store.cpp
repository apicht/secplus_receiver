/*
 * Host unit tests for remote_store.h.
 *
 * Build and run from the repository root:
 *   c++ -std=c++17 -Wall -Wextra -o /tmp/test_remote_store tests/test_remote_store.cpp && /tmp/test_remote_store
 */

#include <cstdio>

#include "../esphome/components/secplus_receiver/remote_store.h"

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

static const uint64_t REMOTE_A = 70678577664ULL;
static const uint64_t REMOTE_B = 62088643072ULL;
static const uint32_t WINDOW = 1024;
static const Protocol V1 = Protocol::V1;
static const Protocol V2 = Protocol::V2;

// Enrol `fixed` via two presses at `rolling` and `rolling + 1`.
static int enrol(RemoteStore &store, uint64_t fixed, uint32_t rolling) {
  int slot = -1;
  store.start_learn();
  store.learn(V2, fixed, rolling, &slot);
  store.learn(V2, fixed, rolling + 1, &slot);
  return slot;
}

static void test_unknown_remote_is_not_authenticated() {
  RemoteStore store;
  store.init(4);
  int slot = 99;
  CHECK(store.check(V2, REMOTE_A, 100, WINDOW, &slot) == AuthResult::UNKNOWN);
  CHECK(slot == -1);
}

static void test_learn_needs_two_presses() {
  RemoteStore store;
  store.init(4);
  int slot = -1;

  CHECK(store.learn(V2, REMOTE_A, 100, &slot) == LearnResult::NOT_LEARNING);

  store.start_learn();
  CHECK(store.learn(V2, REMOTE_A, 100, &slot) == LearnResult::PENDING);
  CHECK(store.find(V2, REMOTE_A) == -1);
  CHECK(store.learning());

  CHECK(store.learn(V2, REMOTE_A, 101, &slot) == LearnResult::LEARNED);
  CHECK(slot == 0);
  CHECK(store.find(V2, REMOTE_A) == 0);
  CHECK(!store.learning());  // one remote per learn window
  CHECK(store.slot(0).rolling == 101);
}

static void test_learn_ignores_repeat_of_same_frame() {
  RemoteStore store;
  store.init(4);
  int slot = -1;
  store.start_learn();
  CHECK(store.learn(V2, REMOTE_A, 100, &slot) == LearnResult::PENDING);
  // Same counter again (remote repeats a frame while the button is held).
  CHECK(store.learn(V2, REMOTE_A, 100, &slot) == LearnResult::PENDING);
  CHECK(store.find(V2, REMOTE_A) == -1);
}

static void test_learn_different_remote_restarts_candidate() {
  RemoteStore store;
  store.init(4);
  int slot = -1;
  store.start_learn();
  CHECK(store.learn(V2, REMOTE_A, 100, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V2, REMOTE_B, 500, &slot) == LearnResult::PENDING);  // neighbour's stray press
  CHECK(store.learn(V2, REMOTE_A, 101, &slot) == LearnResult::PENDING);  // A must start over
  CHECK(store.learn(V2, REMOTE_A, 102, &slot) == LearnResult::LEARNED);
  CHECK(store.find(V2, REMOTE_B) == -1);

  // A different remote whose counter happens to be one ahead confirms nothing.
  RemoteStore adjacent;
  adjacent.init(4);
  adjacent.start_learn();
  CHECK(adjacent.learn(V2, REMOTE_A, 100, &slot) == LearnResult::PENDING);
  CHECK(adjacent.learn(V2, REMOTE_B, 101, &slot) == LearnResult::PENDING);
  CHECK(adjacent.find(V2, REMOTE_A) == -1 && adjacent.find(V2, REMOTE_B) == -1);

  // The confirming press may be at most LEARN_MAX_STEP ahead.
  RemoteStore edge;
  edge.init(4);
  edge.start_learn();
  CHECK(edge.learn(V2, REMOTE_A, 100, &slot) == LearnResult::PENDING);
  CHECK(edge.learn(V2, REMOTE_A, 100 + LEARN_MAX_STEP, &slot) == LearnResult::LEARNED);
}

static void test_learn_rejects_large_or_backward_step() {
  RemoteStore store;
  store.init(4);
  int slot = -1;
  store.start_learn();
  store.learn(V2, REMOTE_A, 100, &slot);
  CHECK(store.learn(V2, REMOTE_A, 100 + LEARN_MAX_STEP + 1, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V2, REMOTE_A, 50, &slot) == LearnResult::PENDING);
  CHECK(store.find(V2, REMOTE_A) == -1);
}

static void test_authenticate_within_window_and_reject_replay() {
  RemoteStore store;
  store.init(4);
  enrol(store, REMOTE_A, 100);  // stored counter is 101
  int slot = -1;

  // The enrolment presses themselves are replays.
  CHECK(store.check(V2, REMOTE_A, 100, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(store.check(V2, REMOTE_A, 101, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(slot == 0);

  CHECK(store.check(V2, REMOTE_A, 102, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(slot == 0);
  CHECK(store.slot(0).rolling == 102);

  // Replaying the accepted code fails.
  CHECK(store.check(V2, REMOTE_A, 102, WINDOW, &slot) == AuthResult::REJECTED);

  // Presses made out of range skip counts; still accepted inside the window.
  CHECK(store.check(V2, REMOTE_A, 102 + WINDOW, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  // An older recording captured in between is now a replay.
  CHECK(store.check(V2, REMOTE_A, 500, WINDOW, &slot) == AuthResult::REJECTED);
  // Beyond the window is rejected and leaves the counter alone.
  uint32_t last = store.slot(0).rolling;
  CHECK(store.check(V2, REMOTE_A, last + WINDOW + 1, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(store.slot(0).rolling == last);
}

static void test_counter_wraps_at_28_bits() {
  RemoteStore store;
  store.init(4);
  enrol(store, REMOTE_A, ROLLING_MASK - 2);  // stored counter is ROLLING_MASK - 1
  int slot = -1;
  CHECK(store.check(V2, REMOTE_A, ROLLING_MASK, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(store.check(V2, REMOTE_A, 0, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(store.check(V2, REMOTE_A, ROLLING_MASK, WINDOW, &slot) == AuthResult::REJECTED);
}

static void test_slots_fill_and_full() {
  RemoteStore store;
  store.init(2);
  CHECK(enrol(store, REMOTE_A, 10) == 0);
  CHECK(enrol(store, REMOTE_B, 20) == 1);

  int slot = -1;
  store.start_learn();
  store.learn(V2, 12345, 1, &slot);
  CHECK(store.learn(V2, 12345, 2, &slot) == LearnResult::FULL);
  CHECK(slot == -1);
  CHECK(!store.learning());
}

static void test_forget_frees_slot_and_revokes() {
  RemoteStore store;
  store.init(2);
  enrol(store, REMOTE_A, 10);
  enrol(store, REMOTE_B, 20);
  int slot = -1;

  CHECK(store.forget(0));
  CHECK(!store.occupied(0));
  CHECK(store.check(V2, REMOTE_A, 12, WINDOW, &slot) == AuthResult::UNKNOWN);
  CHECK(store.check(V2, REMOTE_B, 22, WINDOW, &slot) == AuthResult::AUTHENTICATED);  // untouched

  CHECK(!store.forget(0));   // already empty
  CHECK(!store.forget(99));  // out of range

  CHECK(enrol(store, 12345, 1) == 0);  // freed slot is reused
}

static void test_static_remote_trusts_first_use_and_cannot_be_forgotten() {
  RemoteStore store;
  store.init(2);
  size_t idx = store.add_static(V2, REMOTE_A);
  CHECK(idx == 2);
  CHECK(store.is_static(idx));
  int slot = -1;

  CHECK(store.check(V2, REMOTE_A, 5000, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(slot == 2);
  CHECK(store.check(V2, REMOTE_A, 5000, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(store.check(V2, REMOTE_A, 5001, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(!store.forget(idx));
  CHECK(store.occupied(idx));
}

static void test_resync_moves_forward_only() {
  RemoteStore store;
  store.init(2);
  enrol(store, REMOTE_A, 100);  // stored counter is 101
  int slot = -1;

  // Far beyond the window: normal presses are rejected...
  CHECK(store.check(V2, REMOTE_A, 50000, WINDOW, &slot) == AuthResult::REJECTED);
  // ...but two presses in learn mode move the counter forward.
  store.start_learn();
  CHECK(store.learn(V2, REMOTE_A, 50001, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V2, REMOTE_A, 50002, &slot) == LearnResult::RESYNCED);
  CHECK(slot == 0);
  CHECK(store.slot(0).rolling == 50002);
  CHECK(!store.learning());
  CHECK(store.find(V2, REMOTE_A) == 0);  // no duplicate slot

  // Two old consecutive recordings cannot wind the counter back.
  store.start_learn();
  CHECK(store.learn(V2, REMOTE_A, 200, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V2, REMOTE_A, 201, &slot) == LearnResult::REJECTED);
  CHECK(store.slot(0).rolling == 50002);
}

static void test_restore_from_flash() {
  RemoteStore saved_from;
  saved_from.init(2);
  enrol(saved_from, REMOTE_A, 100);
  RemoteSlot learned = saved_from.slot(0);

  RemoteStore store;
  store.init(2);
  size_t st = store.add_static(V2, REMOTE_B);
  int slot = -1;

  store.restore(0, learned);
  store.restore(1, RemoteSlot{0, 0, 0});  // empty slot stays empty
  CHECK(store.find(V2, REMOTE_A) == 0);
  CHECK(!store.occupied(1));
  CHECK(store.check(V2, REMOTE_A, 101, WINDOW, &slot) == AuthResult::REJECTED);  // counter survived
  CHECK(store.check(V2, REMOTE_A, 102, WINDOW, &slot) == AuthResult::AUTHENTICATED);

  // Static slot: counter restored only when saved for the same fixed code.
  store.restore(st, RemoteSlot{12345, 900, (uint8_t) (SLOT_OCCUPIED | SLOT_HAS_COUNTER)});
  CHECK(store.check(V2, REMOTE_B, 10, WINDOW, &slot) == AuthResult::AUTHENTICATED);  // still first use
  store.restore(st, RemoteSlot{REMOTE_B, 900, (uint8_t) (SLOT_OCCUPIED | SLOT_HAS_COUNTER)});
  CHECK(store.check(V2, REMOTE_B, 900, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(store.check(V2, REMOTE_B, 901, WINDOW, &slot) == AuthResult::AUTHENTICATED);

  // A learned copy of a code that is now static is dropped, not duplicated.
  RemoteStore store2;
  store2.init(2);
  store2.add_static(V2, REMOTE_A);
  store2.restore(0, learned);
  CHECK(!store2.occupied(0));
  CHECK(store2.find(V2, REMOTE_A) == 2);
}

static void test_static_remote_recovers_after_counter_pushed_ahead() {
  RemoteStore store;
  store.init(2);
  size_t idx = store.add_static(V2, REMOTE_A);
  int slot = -1;
  CHECK(!store.reset_counter(idx));  // no counter yet
  CHECK(store.check(V2, REMOTE_A, 100, WINDOW, &slot) == AuthResult::AUTHENTICATED);

  // Forged codes walk the stored counter ahead of the real remote.
  CHECK(store.check(V2, REMOTE_A, 100 + WINDOW, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(store.check(V2, REMOTE_A, 100 + 2 * WINDOW, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  // The real remote is now behind: rejected, and learn mode will not resync it.
  CHECK(store.check(V2, REMOTE_A, 101, WINDOW, &slot) == AuthResult::REJECTED);
  store.start_learn();
  CHECK(store.learn(V2, REMOTE_A, 102, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V2, REMOTE_A, 103, &slot) == LearnResult::REJECTED);
  CHECK(store.learning());  // a rejected resync leaves learn mode open
  store.stop_learn();

  // Resetting the counter returns the slot to trust-on-first-use, at any
  // counter: the real remote may be far beyond the window from zero.
  CHECK(store.reset_counter(idx));
  CHECK(store.occupied(idx));
  CHECK(store.check(V2, REMOTE_A, 50000, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(store.check(V2, REMOTE_A, 50000, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(store.check(V2, REMOTE_A, 50001 + WINDOW, WINDOW, &slot) == AuthResult::REJECTED);  // window is back

  CHECK(!store.reset_counter(0));   // learn slots are forgotten, not reset
  CHECK(!store.reset_counter(99));  // out of range
}

static void test_static_remote_resyncs_forward_in_learn_mode() {
  RemoteStore store;
  store.init(1);
  size_t idx = store.add_static(V2, REMOTE_A);
  int slot = -1;
  CHECK(store.check(V2, REMOTE_A, 100, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  store.start_learn();
  CHECK(store.learn(V2, REMOTE_A, 70000, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V2, REMOTE_A, 70001, &slot) == LearnResult::RESYNCED);
  CHECK(slot == (int) idx);
  CHECK(store.slot(idx).rolling == 70001);
}

static void test_resync_forward_limit_boundary() {
  const uint32_t stored = 101;
  for (int over = 0; over <= 1; over++) {
    RemoteStore store;
    store.init(1);
    enrol(store, REMOTE_A, 100);  // stored counter is 101
    int slot = -1;
    // Second press lands FORWARD_LIMIT - 1 (allowed) or FORWARD_LIMIT (refused) ahead.
    uint32_t second = (stored + FORWARD_LIMIT - 1 + (uint32_t) over) & ROLLING_MASK;
    store.start_learn();
    CHECK(store.learn(V2, REMOTE_A, (second - 1) & ROLLING_MASK, &slot) == LearnResult::PENDING);
    CHECK(store.learn(V2, REMOTE_A, second, &slot) == (over ? LearnResult::REJECTED : LearnResult::RESYNCED));
    CHECK(store.slot(0).rolling == (over ? stored : second));
  }
}

static void test_resync_rejects_counter_equal_to_stored() {
  RemoteStore store;
  store.init(1);
  enrol(store, REMOTE_A, 100);  // stored counter is 101
  int slot = -1;
  store.start_learn();
  CHECK(store.learn(V2, REMOTE_A, 100, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V2, REMOTE_A, 101, &slot) == LearnResult::REJECTED);  // not ahead of 101
}

static void test_restore_sanitises_saved_records() {
  const uint8_t both = SLOT_OCCUPIED | SLOT_HAS_COUNTER;
  RemoteStore store;
  store.init(2);
  int slot = -1;

  // Bits above the 28-bit counter are dropped.
  store.restore(0, RemoteSlot{REMOTE_A, 0xF0000064u, both});
  CHECK(store.slot(0).rolling == 100);
  CHECK(store.check(V2, REMOTE_A, 101, WINDOW, &slot) == AuthResult::AUTHENTICATED);

  // A learned record without a counter would be trusted at any counter: not loaded.
  store.restore(1, RemoteSlot{REMOTE_B, 0, SLOT_OCCUPIED});
  CHECK(!store.occupied(1));
  CHECK(store.check(V2, REMOTE_B, 999999, WINDOW, &slot) == AuthResult::UNKNOWN);
}

static void test_restore_carries_counter_from_learned_copy_to_static() {
  const uint8_t both = SLOT_OCCUPIED | SLOT_HAS_COUNTER;

  // REMOTE_A was learned (counter 500), then added to the static list.
  RemoteStore store;
  store.init(2);
  size_t idx = store.add_static(V2, REMOTE_A);
  CHECK(store.restore(0, RemoteSlot{REMOTE_A, 500, both}) == (int) idx);
  CHECK(!store.occupied(0));
  int slot = -1;
  CHECK(store.check(V2, REMOTE_A, 400, WINDOW, &slot) == AuthResult::REJECTED);  // old capture
  CHECK(store.check(V2, REMOTE_A, 501, WINDOW, &slot) == AuthResult::AUTHENTICATED);

  // The static slot's own saved counter never moves the counter backwards...
  RemoteStore newer_learned;
  newer_learned.init(2);
  idx = newer_learned.add_static(V2, REMOTE_A);
  newer_learned.restore(0, RemoteSlot{REMOTE_A, 500, both});
  CHECK(newer_learned.restore(idx, RemoteSlot{REMOTE_A, 300, both}) == -1);
  CHECK(newer_learned.slot(idx).rolling == 500);

  // ...but does move it forwards.
  RemoteStore newer_static;
  newer_static.init(2);
  idx = newer_static.add_static(V2, REMOTE_A);
  newer_static.restore(0, RemoteSlot{REMOTE_A, 500, both});
  newer_static.restore(idx, RemoteSlot{REMOTE_A, 900, both});
  CHECK(newer_static.slot(idx).rolling == 900);

  // The same remote saved in two learn slots keeps one copy, newest counter.
  RemoteStore dup;
  dup.init(2);
  CHECK(dup.restore(0, RemoteSlot{REMOTE_B, 10, both}) == -1);
  CHECK(dup.restore(1, RemoteSlot{REMOTE_B, 20, both}) == 0);
  CHECK(!dup.occupied(1));
  CHECK(dup.slot(0).rolling == 20);
}

// ── Security+ 1.0 ────────────────────────────────────────────────────────────
// A 1.0 counter is 32 bits wide and rises by 3 per press; its lowest bit is
// not sent, so the receiver sees even values stepping by 2 and 4 in turn.

static const uint64_t REMOTE_V1 = 1234567890ULL;  // made up; also a valid 2.0 fixed code
static const uint32_t PRESS_V1 = COUNTS_PER_PRESS_V1;

static void test_v1_code_does_not_match_v2_slot() {
  RemoteStore store;
  store.init(2);
  int slot = -1;

  // Enrolled as 2.0: the same number arriving as a 1.0 code is unknown.
  store.start_learn();
  store.learn(V2, REMOTE_V1, 100, &slot);
  CHECK(store.learn(V2, REMOTE_V1, 101, &slot) == LearnResult::LEARNED);
  CHECK(store.find(V2, REMOTE_V1) == 0);
  CHECK(store.find(V1, REMOTE_V1) == -1);
  CHECK(store.check(V1, REMOTE_V1, 102, WINDOW, &slot) == AuthResult::UNKNOWN);
  CHECK(slot == -1);
  CHECK(store.slot(0).rolling == 101);  // the 2.0 counter did not move

  // Learning it as 1.0 takes a second slot; each keeps its own counter.
  store.start_learn();
  store.learn(V1, REMOTE_V1, 5000, &slot);
  CHECK(store.learn(V1, REMOTE_V1, 5002, &slot) == LearnResult::LEARNED);
  CHECK(slot == 1);
  CHECK(slot_protocol(store.slot(0)) == V2);
  CHECK(slot_protocol(store.slot(1)) == V1);
  CHECK(store.check(V2, REMOTE_V1, 5004, WINDOW, &slot) == AuthResult::REJECTED);  // beyond the 2.0 window
  CHECK(store.check(V2, REMOTE_V1, 102, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(slot == 0);
  CHECK(store.check(V1, REMOTE_V1, 102, WINDOW, &slot) == AuthResult::REJECTED);  // behind the 1.0 counter
  CHECK(slot == 1);
  CHECK(store.check(V1, REMOTE_V1, 5004, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(slot == 1);

  // A 1.0 slot is not matched by a 2.0 code either.
  RemoteStore only_v1;
  only_v1.init(1);
  only_v1.add_static(V1, REMOTE_V1);
  CHECK(only_v1.check(V2, REMOTE_V1, 10, WINDOW, &slot) == AuthResult::UNKNOWN);
  CHECK(only_v1.check(V1, REMOTE_V1, 10, WINDOW, &slot) == AuthResult::AUTHENTICATED);
}

static void test_v1_learn_needs_two_presses_of_the_same_protocol() {
  RemoteStore store;
  store.init(2);
  int slot = -1;
  store.start_learn();
  CHECK(store.learn(V2, REMOTE_V1, 100, &slot) == LearnResult::PENDING);
  // Same number, counter one press ahead, other protocol: confirms nothing.
  CHECK(store.learn(V1, REMOTE_V1, 102, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V2, REMOTE_V1, 101, &slot) == LearnResult::PENDING);
  CHECK(store.find(V1, REMOTE_V1) == -1 && store.find(V2, REMOTE_V1) == -1);

  // A repeat of the same packet does not confirm; the next press does.
  CHECK(store.learn(V1, REMOTE_V1, 200, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V1, REMOTE_V1, 200, &slot) == LearnResult::PENDING);
  CHECK(store.learn(V1, REMOTE_V1, 202, &slot) == LearnResult::LEARNED);
  CHECK(store.slot(0).rolling == 202);
  CHECK(store.slot(0).flags == (SLOT_OCCUPIED | SLOT_HAS_COUNTER | SLOT_PROTOCOL_V1));

  // The confirming press may be at most LEARN_MAX_STEP presses ahead.
  for (uint32_t over = 0; over <= 1; over++) {
    RemoteStore edge;
    edge.init(1);
    edge.start_learn();
    edge.learn(V1, REMOTE_V1, 1000, &slot);
    // Rolling values are even: an odd one never reaches the store.
    CHECK(edge.learn(V1, REMOTE_V1, 1000 + LEARN_MAX_STEP * PRESS_V1 + 2 * over, &slot) ==
          (over ? LearnResult::PENDING : LearnResult::LEARNED));
  }
}

static void test_v1_window_and_replay() {
  RemoteStore store;
  store.init(1);
  int slot = -1;
  store.start_learn();
  store.learn(V1, REMOTE_V1, 1000, &slot);
  store.learn(V1, REMOTE_V1, 1002, &slot);  // stored counter is 1002

  CHECK(store.check(V1, REMOTE_V1, 1000, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(store.check(V1, REMOTE_V1, 1002, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(store.check(V1, REMOTE_V1, 1006, WINDOW, &slot) == AuthResult::AUTHENTICATED);  // step of 4
  CHECK(store.check(V1, REMOTE_V1, 1006, WINDOW, &slot) == AuthResult::REJECTED);       // replay
  CHECK(store.check(V1, REMOTE_V1, 1008, WINDOW, &slot) == AuthResult::AUTHENTICATED);  // step of 2

  // The window is in presses: WINDOW presses ahead is the last one accepted.
  uint32_t last = 1008;
  CHECK(store.check(V1, REMOTE_V1, last + WINDOW * PRESS_V1 + 2, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(store.slot(0).rolling == last);
  CHECK(store.check(V1, REMOTE_V1, last + WINDOW * PRESS_V1, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  // The same window for a 2.0 remote is WINDOW counts, not three times that.
  RemoteStore v2;
  v2.init(1);
  v2.add_static(V2, REMOTE_V1);
  v2.check(V2, REMOTE_V1, 1008, WINDOW, &slot);
  CHECK(v2.check(V2, REMOTE_V1, 1008 + WINDOW + 1, WINDOW, &slot) == AuthResult::REJECTED);
}

static void test_v1_counter_is_32_bits() {
  RemoteStore store;
  store.init(1);
  int slot = -1;
  // Above the 28-bit range of a 2.0 counter: the high bits must be kept, or
  // 0x10000064 and 0x20000064 would be the same counter.
  store.start_learn();
  store.learn(V1, REMOTE_V1, 0x10000062u, &slot);
  CHECK(store.learn(V1, REMOTE_V1, 0x10000064u, &slot) == LearnResult::LEARNED);
  CHECK(store.slot(0).rolling == 0x10000064u);
  CHECK(store.check(V1, REMOTE_V1, 0x20000066u, WINDOW, &slot) == AuthResult::REJECTED);  // far ahead
  CHECK(store.check(V1, REMOTE_V1, 0x00000066u, WINDOW, &slot) == AuthResult::REJECTED);  // far behind
  CHECK(store.check(V1, REMOTE_V1, 0x10000066u, WINDOW, &slot) == AuthResult::AUTHENTICATED);

  // Wraps at 32 bits.
  RemoteStore wrap;
  wrap.init(1);
  wrap.start_learn();
  wrap.learn(V1, REMOTE_V1, 0xFFFFFFFAu, &slot);
  wrap.learn(V1, REMOTE_V1, 0xFFFFFFFCu, &slot);
  CHECK(wrap.check(V1, REMOTE_V1, 0xFFFFFFFEu, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(wrap.check(V1, REMOTE_V1, 2, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(wrap.check(V1, REMOTE_V1, 0xFFFFFFFEu, WINDOW, &slot) == AuthResult::REJECTED);

  // Resync in learn mode moves forward only, up to half the 32-bit space.
  for (uint32_t over = 0; over <= 1; over++) {
    RemoteStore resync;
    resync.init(1);
    resync.start_learn();
    resync.learn(V1, REMOTE_V1, 98, &slot);
    resync.learn(V1, REMOTE_V1, 100, &slot);  // stored counter is 100
    uint32_t second = 100 + forward_limit(V1) - 2 + 2 * over;
    resync.start_learn();
    resync.learn(V1, REMOTE_V1, second - 2, &slot);
    CHECK(resync.learn(V1, REMOTE_V1, second, &slot) == (over ? LearnResult::REJECTED : LearnResult::RESYNCED));
    CHECK(resync.slot(0).rolling == (over ? 100 : second));
  }
}

// What the receiver sees of a counter that adds 3 per press and wraps at 32
// bits: the lowest bit is not sent.
static uint32_t v1_seen(uint32_t counter) { return counter & 0xFFFFFFFEu; }

// The window is in presses for any `window`, odd ones included. n presses of
// a real remote show as 3n counts, or 3n - 1 or 3n + 1 when n is odd.
static void test_v1_window_is_in_presses() {
  const uint8_t flags = SLOT_OCCUPIED | SLOT_HAS_COUNTER | SLOT_PROTOCOL_V1;
  int slot = -1;
  for (uint32_t window : {1u, 2u, 3u, 5u, 16u, 1023u, 1024u, 65535u}) {
    // Both positions in the 2/4 cycle: the stored counter is an even or an
    // odd real counter with its lowest bit dropped.
    for (uint32_t start : {600000u, 600003u}) {
      // Every press heard, and only every `window`-th press heard.
      for (uint32_t heard_every : {1u, window}) {
        RemoteStore store;
        store.init(1);
        store.restore(0, RemoteSlot{REMOTE_V1, v1_seen(start), flags});
        uint32_t counter = start;
        bool all = true;
        for (int i = 0; i < 12; i++) {
          counter += heard_every * PRESS_V1;
          all = all && store.check(V1, REMOTE_V1, v1_seen(counter), window, &slot) == AuthResult::AUTHENTICATED;
        }
        CHECK(all);
      }
      // One press more than the window is rejected and changes nothing.
      RemoteStore store;
      store.init(1);
      store.restore(0, RemoteSlot{REMOTE_V1, v1_seen(start), flags});
      const uint32_t beyond = v1_seen(start + (window + 1) * PRESS_V1);
      CHECK(store.check(V1, REMOTE_V1, beyond, window, &slot) == AuthResult::REJECTED);
      CHECK(store.slot(0).rolling == v1_seen(start));
      CHECK(store.check(V1, REMOTE_V1, v1_seen(start + window * PRESS_V1), window, &slot) ==
            AuthResult::AUTHENTICATED);
    }
  }
  // Learn: the confirming press may be LEARN_MAX_STEP presses on, not one more.
  for (uint32_t start : {600000u, 600003u}) {
    for (uint32_t over = 0; over <= 1; over++) {
      RemoteStore store;
      store.init(1);
      store.start_learn();
      store.learn(V1, REMOTE_V1, v1_seen(start), &slot);
      CHECK(store.learn(V1, REMOTE_V1, v1_seen(start + (LEARN_MAX_STEP + over) * PRESS_V1), &slot) ==
            (over ? LearnResult::PENDING : LearnResult::LEARNED));
    }
  }
}

// A transmitter a few hundred presses below 2^32 is pressed until its counter
// has gone past zero. (That a real transmitter wraps this way is assumed.)
static void test_v1_counter_wraps_past_zero() {
  int slot = -1;
  uint32_t counter = 0u - 900u;  // made up

  RemoteStore store;
  store.init(1);
  store.start_learn();
  store.learn(V1, REMOTE_V1, v1_seen(counter), &slot);
  counter += PRESS_V1;
  CHECK(store.learn(V1, REMOTE_V1, v1_seen(counter), &slot) == LearnResult::LEARNED);

  // Every press authenticates, before, across and after the wrap, and the
  // code just used is never accepted again.
  bool wrapped = false;
  for (int press = 0; press < 600; press++) {
    const uint32_t before = v1_seen(counter);
    counter += PRESS_V1;
    wrapped = wrapped || v1_seen(counter) < before;
    CHECK(store.check(V1, REMOTE_V1, v1_seen(counter), WINDOW, &slot) == AuthResult::AUTHENTICATED);
    CHECK(store.slot(0).rolling == v1_seen(counter));
    CHECK(store.check(V1, REMOTE_V1, before, WINDOW, &slot) == AuthResult::REJECTED);
    CHECK(store.check(V1, REMOTE_V1, v1_seen(counter), WINDOW, &slot) == AuthResult::REJECTED);
  }
  CHECK(wrapped && counter < 2000);
  // Codes from before the wrap are behind, not ahead.
  CHECK(store.check(V1, REMOTE_V1, 0xFFFFFFFEu, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(store.check(V1, REMOTE_V1, v1_seen(0u - 900u), WINDOW, &slot) == AuthResult::REJECTED);

  // The window reaches across the wrap and ends where it should.
  RemoteStore edge;
  edge.init(1);
  edge.restore(0, RemoteSlot{REMOTE_V1, 0xFFFFFFF0u, SLOT_OCCUPIED | SLOT_HAS_COUNTER | SLOT_PROTOCOL_V1});
  const uint32_t reach = WINDOW * PRESS_V1;  // even
  CHECK(edge.check(V1, REMOTE_V1, 0xFFFFFFF0u + reach + 2, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(edge.slot(0).rolling == 0xFFFFFFF0u);
  CHECK(edge.check(V1, REMOTE_V1, 0xFFFFFFF0u + reach, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  CHECK(edge.slot(0).rolling == reach - 0x10u);

  // Learning with the two presses on either side of the wrap.
  RemoteStore learn;
  learn.init(1);
  learn.start_learn();
  learn.learn(V1, REMOTE_V1, 0xFFFFFFFEu, &slot);
  CHECK(learn.learn(V1, REMOTE_V1, 2, &slot) == LearnResult::LEARNED);
  CHECK(learn.slot(0).rolling == 2);
  CHECK(learn.check(V1, REMOTE_V1, 0xFFFFFFFEu, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(learn.check(V1, REMOTE_V1, 4, WINDOW, &slot) == AuthResult::AUTHENTICATED);
  // Backwards across the wrap is not a second press.
  learn.start_learn();
  learn.learn(V1, REMOTE_B, 2, &slot);
  CHECK(learn.learn(V1, REMOTE_B, 0xFFFFFFFEu, &slot) == LearnResult::PENDING);

  // Resync of an enrolled remote from a counter saved before the wrap.
  RemoteStore resync;
  resync.init(1);
  resync.restore(0, RemoteSlot{REMOTE_V1, 0xFFFFFFF0u, SLOT_OCCUPIED | SLOT_HAS_COUNTER | SLOT_PROTOCOL_V1});
  resync.start_learn();
  resync.learn(V1, REMOTE_V1, 0x1000u, &slot);
  CHECK(resync.learn(V1, REMOTE_V1, 0x1002u, &slot) == LearnResult::RESYNCED);
  CHECK(resync.slot(0).rolling == 0x1002u);
}

static void test_v1_restore_from_flash() {
  const uint8_t both = SLOT_OCCUPIED | SLOT_HAS_COUNTER;
  const uint8_t both_v1 = both | SLOT_PROTOCOL_V1;
  int slot = -1;

  // A 1.0 record keeps its protocol and all 32 counter bits.
  RemoteStore store;
  store.init(2);
  store.restore(0, RemoteSlot{REMOTE_V1, 0xF0000064u, both_v1});
  CHECK(store.find(V1, REMOTE_V1) == 0 && store.find(V2, REMOTE_V1) == -1);
  CHECK(store.slot(0).rolling == 0xF0000064u);
  CHECK(store.check(V2, REMOTE_V1, 0x65u, WINDOW, &slot) == AuthResult::UNKNOWN);
  CHECK(store.check(V1, REMOTE_V1, 0xF0000066u, WINDOW, &slot) == AuthResult::AUTHENTICATED);

  // A record saved before 1.0 support has no protocol bit: it loads as 2.0.
  store.restore(1, RemoteSlot{REMOTE_B, 500, both});
  CHECK(slot_protocol(store.slot(1)) == V2);
  CHECK(store.check(V1, REMOTE_B, 502, WINDOW, &slot) == AuthResult::UNKNOWN);
  CHECK(store.check(V2, REMOTE_B, 501, WINDOW, &slot) == AuthResult::AUTHENTICATED);

  // The same number saved once per protocol is two remotes, not a duplicate.
  RemoteStore pair;
  pair.init(2);
  CHECK(pair.restore(0, RemoteSlot{REMOTE_V1, 10, both}) == -1);
  CHECK(pair.restore(1, RemoteSlot{REMOTE_V1, 20, both_v1}) == -1);
  CHECK(pair.occupied(0) && pair.occupied(1));

  // A static slot takes a saved counter only from its own protocol.
  RemoteStore fixed_v1;
  fixed_v1.init(1);
  size_t idx = fixed_v1.add_static(V1, REMOTE_V1);
  fixed_v1.restore(idx, RemoteSlot{REMOTE_V1, 900, both});
  CHECK(!(fixed_v1.slot(idx).flags & SLOT_HAS_COUNTER));
  fixed_v1.restore(idx, RemoteSlot{REMOTE_V1, 900, both_v1});
  CHECK(fixed_v1.check(V1, REMOTE_V1, 900, WINDOW, &slot) == AuthResult::REJECTED);
  CHECK(fixed_v1.check(V1, REMOTE_V1, 902, WINDOW, &slot) == AuthResult::AUTHENTICATED);

  // A learned 2.0 copy is not merged into a static 1.0 remote of the same number.
  RemoteStore mixed;
  mixed.init(1);
  mixed.add_static(V1, REMOTE_V1);
  CHECK(mixed.restore(0, RemoteSlot{REMOTE_V1, 500, both}) == -1);
  CHECK(mixed.occupied(0) && slot_protocol(mixed.slot(0)) == V2);
}

int main() {
  test_unknown_remote_is_not_authenticated();
  test_learn_needs_two_presses();
  test_learn_ignores_repeat_of_same_frame();
  test_learn_different_remote_restarts_candidate();
  test_learn_rejects_large_or_backward_step();
  test_authenticate_within_window_and_reject_replay();
  test_counter_wraps_at_28_bits();
  test_slots_fill_and_full();
  test_forget_frees_slot_and_revokes();
  test_static_remote_trusts_first_use_and_cannot_be_forgotten();
  test_resync_moves_forward_only();
  test_restore_from_flash();
  test_static_remote_recovers_after_counter_pushed_ahead();
  test_static_remote_resyncs_forward_in_learn_mode();
  test_resync_forward_limit_boundary();
  test_resync_rejects_counter_equal_to_stored();
  test_restore_sanitises_saved_records();
  test_restore_carries_counter_from_learned_copy_to_static();
  test_v1_code_does_not_match_v2_slot();
  test_v1_learn_needs_two_presses_of_the_same_protocol();
  test_v1_window_and_replay();
  test_v1_counter_is_32_bits();
  test_v1_window_is_in_presses();
  test_v1_counter_wraps_past_zero();
  test_v1_restore_from_flash();

  printf("%d checks, %d failures\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
