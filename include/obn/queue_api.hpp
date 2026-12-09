#pragma once

// Internal C++ interface of the versioned queue integration API
// (obn_queue_api_v1.h is the public C contract; this is its engine).
// Stage 2 scope: capability discovery, read-only multi-printer snapshots
// and polled events. Stage 3 adds the capability-gated command.submit /
// command.get / job.get operations backed by the durable receipt store
// (docs/queue-api-v1-stage3/).

#include <chrono>
#include <cstdint>
#include <string>

namespace obn::queue {

// One host-delivered MQTT frame, post-normalization, exactly as the host
// callback receives it (agent.cpp taps this beside the existing dispatch).
void ingest_frame(const std::string& dev_id, const std::string& json);

// Transport edges for per-device connection_generation / online state.
void note_connected(const std::string& dev_id);
void note_disconnected(const std::string& dev_id);

// Session lifecycle: reason = "login" | "logout" | "agent_replaced".
// Bumps session_epoch, purges snapshots/inventory/events and watch sets.
void note_session_changed(const char* reason);

// Authorized device inventory from the cloud /user/print or /user/bind
// response body (abi_http.cpp calls this after a successful fetch).
void note_devices_from_cloud(const std::string& raw_body);

// True once for a print this process dispatched to `dev_id` in the last
// 5 minutes, matched by the name it was sent with. The agent re-sends a
// refused project_file only then: never someone else's print.
bool claim_rescue(const std::string& dev_id, const std::string& subtask_name,
                  std::chrono::steady_clock::time_point now =
                      std::chrono::steady_clock::now());

// A refused print was not re-sent because its printer was not known to be
// idle; `claimed` says whether claim_rescue had already taken it. Counts
// only for our dispatch's own cloud task id inside the rescue window, and
// only when no LAN copy may have reached the printer: then the printer's
// next IDLE frame frees the lane, and that print is never re-sent.
void rescue_skipped(const std::string& dev_id, const std::string& task_id,
                    bool claimed,
                    std::chrono::steady_clock::time_point now =
                        std::chrono::steady_clock::now());

// Called by the print paths on the queue worker's thread (no-op on any
// other): a LAN project_file is about to be published, or /my/task gave
// this cloud task id.
void note_lan_print_sent(const std::string& dev_id);
void note_cloud_task(const std::string& dev_id, const std::string& task_id);

// Known to be idle, from a fresh frame on a live connection: a print may
// (still) be started there. Offline, unknown or stale is a no.
bool ready_for_print(const std::string& dev_id,
                     std::chrono::steady_clock::time_point now =
                         std::chrono::steady_clock::now());

// C ABI bodies behind obn_queue_call_v1 / obn_queue_free_v1 (abi_queue.cpp).
std::int32_t call_v1(const char* request_utf8, std::uint32_t request_bytes,
                     char** response_utf8, std::uint32_t* response_bytes);
void free_v1(char* response_utf8);

#ifdef OBN_TESTING
// Test seams for the stage-3 command path (tests only; absent from
// production builds). Inject the authorized session + config dir the
// receipt store opens with (tests have no live Agent), and suppress
// worker-thread dispatch so accept/replay/lane assertions stay
// deterministic.
void test_set_command_session(const std::string& user_id,
                              const std::string& config_dir);
void test_clear_command_session();
void test_set_dispatch_enabled(bool enabled);
// Simulate the print worker's confirmed dispatch (receipt marker +
// SDK success, no SDK call) so frame-correlation tests can drive
// ingest_frame against a dispatched lane.
void test_mark_dispatched(const std::string& device_id,
                          const std::string& idempotency_key);
// Parse a full print command and return the flat / snake / detail
// mapping strings build_print_params would set (no Agent, no store).
bool test_build_mapping(const std::string& cmd_json, std::string* flat,
                        std::string* snake, std::string* detail,
                        std::string* err);
#endif

} // namespace obn::queue
