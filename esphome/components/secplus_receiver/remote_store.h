/*
 * remote_store.h
 *
 * Table of enrolled Security+ 1.0 and 2.0 remotes with rolling-counter
 * replay protection and a two-press learn mode. Every slot is tagged with its
 * protocol: a 1.0 code never matches a 2.0 slot, or the other way round, even
 * when the two fixed codes are the same number.
 *
 * This header deliberately has no ESPHome dependencies so the logic can be
 * unit-tested on a host machine (see tests/test_remote_store.cpp). The
 * component owns persistence: after any call that reports a change, it saves
 * the affected slot to flash.
 *
 * Security note: neither protocol has a secret key. This table provides an
 * allowlist plus replay protection, which is the same protection a real
 * opener offers. It cannot stop an attacker who captures a transmission and
 * forges the next counter value.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace esphome {
namespace secplus_receiver {

// Values are what the user sees in triggers and YAML (1 or 2).
enum class Protocol : uint8_t {
  V1 = 1,  // Security+ 1.0
  V2 = 2,  // Security+ 2.0
};

// The Security+ 2.0 rolling code is a 28-bit counter.
static const uint32_t ROLLING_MASK = 0x0FFFFFFFu;
// The Security+ 1.0 rolling code is a 32-bit counter.
static const uint32_t ROLLING_MASK_V1 = 0xFFFFFFFFu;

// In learn mode the second press must be at most this many presses after the
// first. A little slack tolerates a press the receiver missed.
static const uint32_t LEARN_MAX_STEP = 16;

// A 2.0 counter more than half the counter space "ahead" is really behind.
static const uint32_t FORWARD_LIMIT = (ROLLING_MASK + 1) / 2;

// A 2.0 remote adds 1 to its counter per press. A 1.0 remote adds 3 (argilo/
// secplus README), and its lowest bit is not transmitted, so the receiver
// sees steps of 2 and 4 in turn. The window and the learn step limit are
// given in presses and converted with counts_for_presses(), so they cover
// the same number of presses for both protocols.
static const uint32_t COUNTS_PER_PRESS_V1 = 3;

inline uint32_t rolling_mask(Protocol p) { return p == Protocol::V1 ? ROLLING_MASK_V1 : ROLLING_MASK; }
inline uint32_t forward_limit(Protocol p) { return rolling_mask(p) / 2 + 1; }
// The furthest the received counter can be ahead after `presses` presses.
// For 1.0, n presses show as 3n counts when n is even and as 3n - 1 or 3n + 1
// when n is odd (the dropped bit), so the limit is 3n + 1. That admits n
// presses whichever way the dropped bit falls and never n + 1, which show as
// at least 3n + 2.
inline uint32_t counts_for_presses(Protocol p, uint32_t presses) {
  return p == Protocol::V1 ? presses * COUNTS_PER_PRESS_V1 + 1 : presses;
}

static const uint8_t SLOT_OCCUPIED = 0x01;     // slot holds a remote
static const uint8_t SLOT_HAS_COUNTER = 0x02;  // rolling field is valid
// Slot holds a Security+ 1.0 remote. Clear means 2.0, so slots saved before
// 1.0 support existed still read as 2.0.
static const uint8_t SLOT_PROTOCOL_V1 = 0x04;

// Persisted as-is; keep the layout stable.
struct RemoteSlot {
  uint64_t fixed;
  uint32_t rolling;
  uint8_t flags;
} __attribute__((packed));

inline Protocol slot_protocol(const RemoteSlot &s) {
  return (s.flags & SLOT_PROTOCOL_V1) ? Protocol::V1 : Protocol::V2;
}
inline uint8_t protocol_flag(Protocol p) { return p == Protocol::V1 ? SLOT_PROTOCOL_V1 : 0; }

enum class AuthResult : uint8_t {
  UNKNOWN,        // fixed code is not enrolled
  REJECTED,       // enrolled, but counter is not ahead within the window (replay or too far ahead)
  AUTHENTICATED,  // enrolled and counter accepted; slot counter was advanced
};

enum class LearnResult : uint8_t {
  NOT_LEARNING,  // learn mode is closed
  PENDING,       // first press recorded, waiting for a confirming press
  LEARNED,       // new remote stored in a free slot
  RESYNCED,      // already-enrolled remote: counter moved forward
  REJECTED,      // already-enrolled remote presented a counter that is not ahead
  FULL,          // no free learn slot
};

class RemoteStore {
 public:
  // Create `learn_slots` empty learnable slots. Call once, before add_static().
  void init(size_t learn_slots) {
    this->slots_.assign(learn_slots, RemoteSlot{0, 0, 0});
    this->learn_slots_ = learn_slots;
  }

  // Append a remote that is fixed in configuration. It cannot be forgotten at
  // runtime; its first counter is trusted on first use. Returns its index.
  size_t add_static(Protocol protocol, uint64_t fixed) {
    this->slots_.push_back(RemoteSlot{fixed, 0, (uint8_t) (SLOT_OCCUPIED | protocol_flag(protocol))});
    return this->slots_.size() - 1;
  }

  size_t size() const { return this->slots_.size(); }
  size_t learn_slots() const { return this->learn_slots_; }
  bool is_static(size_t i) const { return i >= this->learn_slots_; }
  bool occupied(size_t i) const { return i < this->slots_.size() && (this->slots_[i].flags & SLOT_OCCUPIED); }
  const RemoteSlot &slot(size_t i) const { return this->slots_[i]; }

  // Apply a slot loaded from flash. Learn slots take the saved value whole.
  // Static slots only take the counter, and only if it was saved for the
  // same protocol and fixed code that is configured now.
  //
  // Returns -1 normally. If the saved learn slot duplicates a remote that is
  // already in the table (typically one that has since been added to the
  // static list), the copy is dropped, its counter is carried over so replay
  // protection is not lost, and the index of the slot that absorbed it is
  // returned. The caller should then persist both slot `i` (now empty) and
  // the returned slot.
  int restore(size_t i, const RemoteSlot &saved) {
    if (i >= this->slots_.size() || !(saved.flags & SLOT_OCCUPIED)) {
      return -1;
    }
    const Protocol protocol = slot_protocol(saved);
    if (this->is_static(i)) {
      if (saved.fixed == this->slots_[i].fixed && protocol == slot_protocol(this->slots_[i])) {
        this->adopt_counter_(this->slots_[i], saved);
      }
      return -1;
    }
    int existing = this->find(protocol, saved.fixed);
    if (existing >= 0) {
      this->adopt_counter_(this->slots_[existing], saved);
      return existing;
    }
    // A learned remote always has a counter. A record without one is corrupt
    // and would be trusted at any counter, so it is not loaded.
    if (!(saved.flags & SLOT_HAS_COUNTER)) {
      return -1;
    }
    this->slots_[i] = RemoteSlot{saved.fixed, saved.rolling & rolling_mask(protocol),
                                 (uint8_t) (SLOT_OCCUPIED | SLOT_HAS_COUNTER | protocol_flag(protocol))};
    return -1;
  }

  // Index of the slot holding `fixed` for `protocol`, or -1.
  int find(Protocol protocol, uint64_t fixed) const {
    for (size_t i = 0; i < this->slots_.size(); i++) {
      const RemoteSlot &s = this->slots_[i];
      if ((s.flags & SLOT_OCCUPIED) && s.fixed == fixed && slot_protocol(s) == protocol) {
        return (int) i;
      }
    }
    return -1;
  }

  // Check a received code. On AUTHENTICATED the slot counter is advanced and
  // the caller must persist `*slot`. `*slot` is set whenever the remote is
  // enrolled (AUTHENTICATED or REJECTED), otherwise -1. `window` is in
  // presses.
  AuthResult check(Protocol protocol, uint64_t fixed, uint32_t rolling, uint32_t window, int *slot) {
    const uint32_t mask = rolling_mask(protocol);
    rolling &= mask;
    int idx = this->find(protocol, fixed);
    *slot = idx;
    if (idx < 0) {
      return AuthResult::UNKNOWN;
    }
    RemoteSlot &s = this->slots_[idx];
    if (s.flags & SLOT_HAS_COUNTER) {
      uint32_t ahead = (rolling - s.rolling) & mask;
      if (ahead < 1 || ahead > counts_for_presses(protocol, window)) {
        return AuthResult::REJECTED;
      }
    }
    s.rolling = rolling;
    s.flags |= SLOT_HAS_COUNTER;
    return AuthResult::AUTHENTICATED;
  }

  void start_learn() {
    this->learning_ = true;
    this->candidate_valid_ = false;
  }
  void stop_learn() {
    this->learning_ = false;
    this->candidate_valid_ = false;
  }
  bool learning() const { return this->learning_; }

  // Feed a received code while learn mode is open. A remote is accepted only
  // after two presses: the same protocol and fixed code with the counter
  // moving forward.
  // On LEARNED / RESYNCED learn mode closes and the caller must persist `*slot`.
  LearnResult learn(Protocol protocol, uint64_t fixed, uint32_t rolling, int *slot) {
    *slot = -1;
    if (!this->learning_) {
      return LearnResult::NOT_LEARNING;
    }
    const uint32_t mask = rolling_mask(protocol);
    rolling &= mask;

    uint32_t step = (rolling - this->candidate_rolling_) & mask;
    bool confirmed = this->candidate_valid_ && this->candidate_protocol_ == protocol &&
                     this->candidate_fixed_ == fixed && step >= 1 &&
                     step <= counts_for_presses(protocol, LEARN_MAX_STEP);
    if (!confirmed) {
      this->candidate_valid_ = true;
      this->candidate_protocol_ = protocol;
      this->candidate_fixed_ = fixed;
      this->candidate_rolling_ = rolling;
      return LearnResult::PENDING;
    }

    int idx = this->find(protocol, fixed);
    if (idx >= 0) {
      // Already enrolled: allow the counter to move forward only, so a pair of
      // old recordings cannot be used to wind it back.
      RemoteSlot &s = this->slots_[idx];
      *slot = idx;
      if (s.flags & SLOT_HAS_COUNTER) {
        uint32_t ahead = (rolling - s.rolling) & mask;
        if (ahead < 1 || ahead >= forward_limit(protocol)) {
          this->candidate_valid_ = false;
          return LearnResult::REJECTED;
        }
      }
      s.rolling = rolling;
      s.flags |= SLOT_HAS_COUNTER;
      this->stop_learn();
      return LearnResult::RESYNCED;
    }

    for (size_t i = 0; i < this->learn_slots_; i++) {
      if (!(this->slots_[i].flags & SLOT_OCCUPIED)) {
        this->slots_[i] =
            RemoteSlot{fixed, rolling, (uint8_t) (SLOT_OCCUPIED | SLOT_HAS_COUNTER | protocol_flag(protocol))};
        *slot = (int) i;
        this->stop_learn();
        return LearnResult::LEARNED;
      }
    }
    this->stop_learn();
    return LearnResult::FULL;
  }

  // Clear one learnable slot. Returns false if the index is out of range,
  // static, or already empty. The caller must persist the slot on true.
  bool forget(size_t i) {
    if (i >= this->learn_slots_ || !(this->slots_[i].flags & SLOT_OCCUPIED)) {
      return false;
    }
    this->slots_[i] = RemoteSlot{0, 0, 0};
    return true;
  }

  // Discard the stored counter of a static remote, so its next code is
  // trusted again as on first use. This is the only way to recover a static
  // remote whose stored counter has been pushed ahead of the real remote.
  // Returns false if the index is not an occupied static slot with a counter.
  // The caller must persist the slot on true.
  bool reset_counter(size_t i) {
    if (i >= this->slots_.size() || !this->is_static(i) || !(this->slots_[i].flags & SLOT_HAS_COUNTER)) {
      return false;
    }
    this->slots_[i].rolling = 0;
    this->slots_[i].flags &= (uint8_t) ~SLOT_HAS_COUNTER;
    return true;
  }

 protected:
  // Take over a saved counter, but never move an existing counter backwards.
  // Both records are for the same protocol.
  static void adopt_counter_(RemoteSlot &s, const RemoteSlot &saved) {
    if (!(saved.flags & SLOT_HAS_COUNTER)) {
      return;
    }
    const Protocol protocol = slot_protocol(s);
    const uint32_t mask = rolling_mask(protocol);
    uint32_t rolling = saved.rolling & mask;
    if (s.flags & SLOT_HAS_COUNTER) {
      uint32_t ahead = (rolling - s.rolling) & mask;
      if (ahead < 1 || ahead >= forward_limit(protocol)) {
        return;
      }
    }
    s.rolling = rolling;
    s.flags |= SLOT_HAS_COUNTER;
  }

  std::vector<RemoteSlot> slots_;
  size_t learn_slots_{0};

  bool learning_{false};
  bool candidate_valid_{false};
  Protocol candidate_protocol_{Protocol::V2};
  uint64_t candidate_fixed_{0};
  uint32_t candidate_rolling_{0};
};

}  // namespace secplus_receiver
}  // namespace esphome
