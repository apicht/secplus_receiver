/*
 * secplus_receiver.h
 *
 * ESPHome component that decodes Security+ 2.0 (Manchester-encoded OOK) and
 * Security+ 1.0 (pulse-width ternary OOK) transmissions from Chamberlain /
 * LiftMaster / Craftsman garage door remotes.
 *
 * Both decoders run on every burst of pulses. The 1.0 slicer is in
 * secplus_v1.h.
 *
 * The component registers itself directly as a remote_receiver listener and
 * receives decoded pulse trains via on_receive(), so no on_raw lambda wiring
 * is needed in YAML. This mirrors the structure of the acurite component:
 *   https://github.com/swoboda1337/acurite-esphome
 *
 * The decoding is implemented in secplus_receiver.cpp on top of the upstream
 * argilo/secplus C library (secplus.c / secplus.h), which is downloaded at
 * build time by __init__.py.
 */

#pragma once

#include "esphome/core/component.h"
#include "esphome/components/remote_base/remote_base.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/components/api/custom_api_device.h"
#include "esphome/core/automation.h"
#include "esphome/core/preferences.h"

#include <vector>

#include "remote_store.h"
#include "secplus_v1.h"

namespace esphome {
namespace secplus_receiver {

class SecplusReceiverComponent
    : public Component,
      public remote_base::RemoteReceiverListener,
      public api::CustomAPIDevice {

 public:
  void set_fixed_data_sensor(text_sensor::TextSensor *sensor) { this->fixed_data_sensor_ = sensor; }
  void set_rolling_code_sensor(text_sensor::TextSensor *sensor) { this->rolling_code_sensor_ = sensor; }
  void set_remote_id_sensor(text_sensor::TextSensor *sensor) { this->remote_id_sensor_ = sensor; }
  void set_button_sensor(text_sensor::TextSensor *sensor) { this->button_sensor_ = sensor; }
  void set_protocol_sensor(text_sensor::TextSensor *sensor) { this->protocol_sensor_ = sensor; }
  void set_fire_event(bool fire) { this->fire_event_ = fire; }
  // Only act on a code after it has been decoded from two packets in a row.
  // This applies to Security+ 2.0. For 1.0 it is always required.
  void set_require_repeat(bool require) { this->require_repeat_ = require; }

  // ── Authentication (optional) ──────────────────────────────────────────────
  // Enables the enrolled-remote table with `learn_slots` learnable slots.
  void set_authentication(uint8_t learn_slots, uint32_t window, uint32_t learn_timeout_ms) {
    this->auth_enabled_ = true;
    this->window_ = window;
    this->learn_timeout_ms_ = learn_timeout_ms;
    this->store_.init(learn_slots);
  }
  // Remote fixed in YAML; must be called after set_authentication().
  // `protocol` is 1 for Security+ 1.0, 2 for Security+ 2.0.
  void add_static_remote(uint64_t fixed, uint8_t protocol) {
    this->store_.add_static(protocol == 1 ? Protocol::V1 : Protocol::V2, fixed);
  }
  // One sensor per learnable slot, in slot order.
  void add_slot_sensor(text_sensor::TextSensor *sensor) { this->slot_sensors_.push_back(sensor); }

  // Open learn mode: the next remote pressed twice is enrolled. Closes itself
  // after one remote or after the learn timeout.
  void start_learn();
  void stop_learn();
  bool is_learning() const { return this->store_.learning(); }
  // Remove the remote in a learnable slot. `slot` is 1-based, as shown in
  // sensor names, logs and events. For a static remote the slot stays
  // enrolled and only its stored counter is discarded.
  void forget(int slot);
  void forget_all();

  void setup() override;
  void dump_config() override;
  bool on_receive(remote_base::RemoteReceiveData data) override;

  // Automations subscribe here (via the trigger classes below). In every
  // callback `protocol` is 1 for Security+ 1.0 and 2 for Security+ 2.0.
  // (fixed_data, remote_id, button, rolling, protocol)
  void add_on_remote_received_callback(
      std::function<void(uint64_t, uint64_t, uint8_t, uint32_t, uint8_t)> &&callback) {
    this->remote_received_callback_.add(std::move(callback));
  }

  // (fixed_data, remote_id, button, rolling, slot, protocol)
  void add_on_authenticated_callback(
      std::function<void(uint64_t, uint64_t, uint8_t, uint32_t, uint8_t, uint8_t)> &&callback) {
    this->authenticated_callback_.add(std::move(callback));
  }
  // (fixed_data, rolling, slot, protocol): enrolled remote whose counter was not accepted
  void add_on_rejected_callback(std::function<void(uint64_t, uint32_t, uint8_t, uint8_t)> &&callback) {
    this->rejected_callback_.add(std::move(callback));
  }
  // (fixed_data, slot, protocol)
  void add_on_remote_learned_callback(std::function<void(uint64_t, uint8_t, uint8_t)> &&callback) {
    this->remote_learned_callback_.add(std::move(callback));
  }


 protected:
  // Feed a burst of signed pulse durations (us) through the Manchester decoder.
  // Negative = signal LOW (space), positive = signal HIGH (mark).
  void decode_raw_(const int32_t *pulses, int n_pulses);
  // Close the frame in the Manchester buffer (the gap after it was at
  // `gap_level`), pair it with its other half and decode.
  void end_frame_(int gap_level);

  // Look for Security+ 1.0 frames in the same burst of pulses.
  void decode_v1_raw_(const int32_t *pulses, int n_pulses);
  // Handle one candidate 1.0 frame: `n_pulses` pulses between two silences.
  void v1_frame_(const int32_t *pulses, int n_pulses);

  // A decoded code waiting for the next packet to repeat it.
  struct PendingCode {
    bool valid{false};
    uint64_t fixed{0};
    uint32_t rolling{0};
    uint32_t data{0};
    uint32_t ms{0};
  };
  // Record a decoded code in `pending`. Returns true if it repeats the code
  // already there, recently enough.
  bool confirm_repeat_(PendingCode &pending, uint64_t fixed, uint32_t rolling, uint32_t data);

  // Fire the sensors / log line once a packet pair is decoded. `data` and
  // `frame_type` are Security+ 2.0 only.
  void publish_(Protocol protocol, uint32_t rolling, uint64_t fixed, uint32_t data, uint8_t frame_type);

  bool fire_event_{false};
  bool require_repeat_{false};

  // To prevent/limit duplicates: the last code published, per protocol
  // ([0] = 2.0, [1] = 1.0), so that a packet of one protocol in between does
  // not make a repeat of the other look new.
  uint64_t last_fixed[2]{0, 0};
  uint32_t last_rolling[2]{0, 0};

  CallbackManager<void(uint64_t, uint64_t, uint8_t, uint32_t, uint8_t)> remote_received_callback_{};
  CallbackManager<void(uint64_t, uint64_t, uint8_t, uint32_t, uint8_t, uint8_t)> authenticated_callback_{};
  CallbackManager<void(uint64_t, uint32_t, uint8_t, uint8_t)> rejected_callback_{};
  CallbackManager<void(uint64_t, uint8_t, uint8_t)> remote_learned_callback_{};

  // ── Authentication state ───────────────────────────────────────────────────
  // Handle a packet while learn mode is open.
  void handle_learn_(Protocol protocol, uint64_t fixed, uint32_t rolling);
  // Write one slot to flash immediately and refresh its sensor.
  void save_slot_(size_t index);
  void publish_slot_(size_t index);

  bool auth_enabled_{false};
  uint32_t window_{1024};
  uint32_t learn_timeout_ms_{30000};
  RemoteStore store_;
  std::vector<ESPPreferenceObject> slot_prefs_;
  std::vector<text_sensor::TextSensor *> slot_sensors_;



#if ESPHOME_LOG_LEVEL >= ESPHOME_LOG_LEVEL_VERBOSE
    std::string get_bits_string(); 
#endif


  // ── Manchester decoder state ───────────────────────────────────────────────
  // Half-bit levels of the frame being received. Cleared at every gap and at
  // the end of every receive burst.
  uint8_t manchester_[64]{};  // MANCHESTER_BYTES
  int manchester_pos_{0};
  // The last complete frame 1, waiting for its frame 2. 0 bits = none.
  uint8_t frame1_[32]{};  // MAX_DECODED_BYTES
  int frame1_bits_{0};
  uint32_t frame1_ms_{0};
  // The last decoded 2.0 code, waiting for a repeat (require_repeat).
  PendingCode pending_;

  // ── Security+ 1.0 decoder state (kept apart from the 2.0 state) ────────────
  // The last complete frame 1, waiting for its frame 2.
  uint8_t v1_frame1_[V1_PAYLOAD_SYMBOLS]{};
  bool v1_frame1_valid_{false};
  uint32_t v1_frame1_ms_{0};
  // The last decoded 1.0 code, waiting for a repeat (always required).
  PendingCode v1_pending_;

  text_sensor::TextSensor *fixed_data_sensor_{nullptr};
  text_sensor::TextSensor *rolling_code_sensor_{nullptr};
  text_sensor::TextSensor *remote_id_sensor_{nullptr};
  text_sensor::TextSensor *button_sensor_{nullptr};
  text_sensor::TextSensor *protocol_sensor_{nullptr};
};


class RemoteReceivedTrigger : public Trigger<uint64_t, uint64_t, uint8_t, uint32_t, uint8_t> {
 public:
  explicit RemoteReceivedTrigger(SecplusReceiverComponent *parent) {
    parent->add_on_remote_received_callback(
        [this](uint64_t fixed_data, uint64_t remote_id, uint8_t button, uint32_t rolling, uint8_t protocol) {
          this->trigger(fixed_data, remote_id, button, rolling, protocol);
        });
  }
};

class AuthenticatedTrigger : public Trigger<uint64_t, uint64_t, uint8_t, uint32_t, uint8_t, uint8_t> {
 public:
  explicit AuthenticatedTrigger(SecplusReceiverComponent *parent) {
    parent->add_on_authenticated_callback([this](uint64_t fixed_data, uint64_t remote_id, uint8_t button,
                                                 uint32_t rolling, uint8_t slot, uint8_t protocol) {
      this->trigger(fixed_data, remote_id, button, rolling, slot, protocol);
    });
  }
};

class RejectedTrigger : public Trigger<uint64_t, uint32_t, uint8_t, uint8_t> {
 public:
  explicit RejectedTrigger(SecplusReceiverComponent *parent) {
    parent->add_on_rejected_callback([this](uint64_t fixed_data, uint32_t rolling, uint8_t slot, uint8_t protocol) {
      this->trigger(fixed_data, rolling, slot, protocol);
    });
  }
};

class RemoteLearnedTrigger : public Trigger<uint64_t, uint8_t, uint8_t> {
 public:
  explicit RemoteLearnedTrigger(SecplusReceiverComponent *parent) {
    parent->add_on_remote_learned_callback(
        [this](uint64_t fixed_data, uint8_t slot, uint8_t protocol) { this->trigger(fixed_data, slot, protocol); });
  }
};

template<typename... Ts> class LearnAction : public Action<Ts...>, public Parented<SecplusReceiverComponent> {
 public:
  void play(const Ts &...x) override { this->parent_->start_learn(); }
};

template<typename... Ts> class StopLearnAction : public Action<Ts...>, public Parented<SecplusReceiverComponent> {
 public:
  void play(const Ts &...x) override { this->parent_->stop_learn(); }
};

template<typename... Ts> class ForgetAction : public Action<Ts...>, public Parented<SecplusReceiverComponent> {
 public:
  // int, not uint8_t: an out-of-range templated value must be rejected, not
  // wrapped onto a valid slot.
  TEMPLATABLE_VALUE(int, slot)
  void play(const Ts &...x) override { this->parent_->forget(this->slot_.value(x...)); }
};

template<typename... Ts> class ForgetAllAction : public Action<Ts...>, public Parented<SecplusReceiverComponent> {
 public:
  void play(const Ts &...x) override { this->parent_->forget_all(); }
};

}  // namespace secplus_receiver
}  // namespace esphome
