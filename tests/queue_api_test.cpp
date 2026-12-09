// Queue integration API (issues #13/#16, stage 1+2): strict request
// validation, capability discovery, client/watch lifecycle, snapshots,
// event polling, session purge, and obn_read_text_file (issue #17).
//
// Framework: repo convention (int main() + fail_count + CHECK, as in
// push_status_merge_test.cpp). Fixtures load at runtime relative to the
// ctest WORKING_DIRECTORY (tests/fixtures, D-08).

#include "obn/obn_queue_api_v1.h"
#include "obn/agent.hpp"
#include "obn/config.hpp"
#include "obn/queue_api.hpp"
#include "obn/json_lite.hpp"
#include "obn/os_compat.hpp"

#include <openssl/evp.h>

#ifndef _WIN32
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

static int fail_count = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                         #cond);                                        \
            ++fail_count;                                               \
        }                                                               \
    } while (0)

namespace {

namespace json = obn::json;

// Call the C export and parse the envelope. rc must be 0 for every
// well-formed request (application errors still return 0 with ok=false).
struct Envelope {
    int         rc = -1;
    json::Value v;
    std::string text;
};

Envelope call(const std::string& req)
{
    Envelope e;
    char*    out  = nullptr;
    uint32_t n    = 0;
    e.rc          = obn_queue_call_v1(req.data(),
                                      static_cast<uint32_t>(req.size()), &out, &n);
    if (e.rc == 0 && out) {
        e.text.assign(out, n);
        auto p = json::parse(e.text);
        if (p) e.v = std::move(*p);
    }
    if (out) obn_queue_free_v1(out);
    return e;
}

bool ok(const Envelope& e)
{
    return e.rc == 0 && e.v.is_object() && e.v.find("ok").as_bool();
}

std::string err_code(const Envelope& e)
{
    return e.v.find("error.code").as_string();
}

// Minimal request builder: fixed envelope + op-specific body.
std::string req(const char* op, const std::string& body,
                const char* rid = "r1")
{
    std::string s = "{\"api\":1,\"request_id\":\"";
    s += rid;
    s += "\",\"op\":\"";
    s += op;
    s += "\"";
    s += body;
    s += "}";
    return s;
}

bool read_fixture(const char* rel, std::string& out)
{
    std::ifstream in(rel, std::ios::binary);
    if (!in) {
        std::fprintf(stderr, "FAIL cannot open fixture: %s\n", rel);
        ++fail_count;
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

const char* const kFrames[] = {
    "sequences/p1s-print-lifecycle/00-pushall.json",
    "sequences/p1s-print-lifecycle/01-delta-temps.json",
    "sequences/p1s-print-lifecycle/02-delta-progress.json",
    "sequences/p1s-print-lifecycle/03-delta-tray-switch.json",
    "sequences/p1s-print-lifecycle/04-delta-null-clears-wifi.json",
    "sequences/p1s-print-lifecycle/05-delta-pause.json",
    "sequences/p1s-print-lifecycle/06-delta-finish.json",
};

} // namespace

// ---------------------------------------------------------------------------
// Validation: UTF-8, duplicate keys, depth, NUL, oversize, unknown op.
// ---------------------------------------------------------------------------
static void test_validation()
{
    Envelope e;

    // Embedded NUL rejected before parsing.
    {
        std::string r = "{\"api\":1,\"request_id\":\"x\"}";
        r.insert(r.begin() + 5, '\0');
        e = call(r);
        CHECK(e.rc == 0);
        CHECK(!ok(e));
        CHECK(err_code(e) == "invalid_request");
    }

    // Oversize request.
    e = call(std::string(OBN_QUEUE_MAX_REQUEST_BYTES + 1, ' '));
    CHECK(e.rc == 0);
    CHECK(err_code(e) == "invalid_request");

    // Malformed UTF-8 (lone continuation byte).
    {
        std::string r = "{\"api\":1,\"request_id\":\"a\x80\"}";
        e = call(r);
        CHECK(err_code(e) == "invalid_request");
        CHECK(e.v.find("error.message").as_string() == "malformed UTF-8");
    }

    // Duplicate key.
    e = call("{\"api\":1,\"request_id\":\"a\",\"api\":1}");
    CHECK(err_code(e) == "invalid_request");
    CHECK(e.v.find("error.message").as_string().find("duplicate key") == 0);

    // Nesting deeper than 32.
    {
        std::string r = "{\"api\":1,\"request_id\":\"a\",\"x\":";
        for (int i = 0; i < 33; ++i) r += '[';
        r += "1";
        for (int i = 0; i < 33; ++i) r += ']';
        r += "}";
        e = call(r);
        CHECK(err_code(e) == "invalid_request");
        CHECK(e.v.find("error.message").as_string() == "nesting deeper than 32");
    }

    // api version + unknown op.
    e = call("{\"api\":2,\"request_id\":\"a\",\"op\":\"capabilities\"}");
    CHECK(err_code(e) == "unsupported_version");
    e = call("{\"api\":1,\"request_id\":\"a\",\"op\":\"print.submit\"}");
    CHECK(err_code(e) == "not_supported");
    CHECK(e.v.find("op").as_string() == "print.submit");
    CHECK(e.v.find("request_id").as_string() == "a");

    // Null C pointers.
    char* out  = nullptr;
    uint32_t n = 0;
    CHECK(obn_queue_call_v1(nullptr, 4, &out, &n) == -1);
    CHECK(obn_queue_call_v1("{\"api\":1}", 10, nullptr, &n) == -1);
    CHECK(obn_queue_call_v1("{\"api\":1}", 10, &out, nullptr) == -1);
}

// ---------------------------------------------------------------------------
// Capabilities shape + envelope fields.
// ---------------------------------------------------------------------------
static void test_capabilities()
{
    Envelope e = call(req("capabilities", ""));
    CHECK(ok(e));
    CHECK(e.v.find("api").as_number() == 1.0);
    CHECK(!e.v.find("instance_id").as_string().empty());
    CHECK(!e.v.find("session_epoch").as_string().empty());
    CHECK(e.v.find("capabilities_revision").as_string() == "stage3-draft-1");
    CHECK(e.v.find("op").as_string() == "capabilities");

    const json::Value res = e.v.find("result");
    CHECK(res.find("api_versions").as_array().size() == 1);
    CHECK(res.find("api_versions").as_array()[0].as_number() == 1.0);
    CHECK(res.find("operations").as_array().size() == 10);
    CHECK(res.find("command_kinds").as_array().size() == 4);
    CHECK(res.find("command_kinds").as_array()[0].as_string() == "print");
    CHECK(res.find("command_kinds").as_array()[3].as_string() == "stop");
    CHECK(res.find("command_protocol_revision").as_string() == "stage3-draft-1");
    const json::Value sub = res.find("submission");
    CHECK(sub.find("idempotency").as_string() == "durable_at_most_once_dispatch");
    CHECK(sub.find("max_pending_per_device").as_number() == 1.0);
    CHECK(res.find("features").as_array().size() == 2);
    CHECK(res.find("limits.max_clients").as_number() == 4);
    CHECK(res.find("limits.poll_min_interval_ms").as_number() == 500);
    CHECK(res.find("session_state").is_string());

    // Extra top-level field rejected.
    e = call("{\"api\":1,\"request_id\":\"a\",\"op\":\"capabilities\",\"x\":1}");
    CHECK(err_code(e) == "invalid_request");
}

// ---------------------------------------------------------------------------
// Client lifecycle: open/close, lease bounds, capacity, epoch echo.
// ---------------------------------------------------------------------------
static std::string g_epoch;   // epoch captured after client.open
static std::string g_client;  // open client_id

static void test_client_lifecycle()
{
    Envelope e;

    // Bad params.
    e = call(req("client.open", ",\"params\":{\"name\":\"\",\"lease_seconds\":60}"));
    CHECK(err_code(e) == "invalid_request");
    e = call(req("client.open", ",\"params\":{\"name\":\"x\",\"lease_seconds\":10}"));
    CHECK(err_code(e) == "invalid_request");
    e = call(req("client.open", ",\"params\":{\"name\":\"x\"}"));
    CHECK(err_code(e) == "invalid_request");

    // Valid open.
    e = call(req("client.open", ",\"params\":{\"name\":\"t\",\"lease_seconds\":60}", "o1"));
    CHECK(ok(e));
    g_client = e.v.find("result.client_id").as_string();
    g_epoch  = e.v.find("session_epoch").as_string();
    CHECK(!g_client.empty());
    CHECK(e.v.find("result.lease_seconds").as_number() == 60);

    // Capacity: fill to 4, 5th fails.
    std::vector<std::string> extra;
    for (int i = 0; i < 3; ++i) {
        Envelope c = call(req("client.open",
                              ",\"params\":{\"name\":\"x\",\"lease_seconds\":60}"));
        CHECK(ok(c));
        extra.push_back(c.v.find("result.client_id").as_string());
    }
    e = call(req("client.open", ",\"params\":{\"name\":\"x\",\"lease_seconds\":60}"));
    CHECK(err_code(e) == "capacity_exceeded");
    for (const auto& id : extra) {
        Envelope c = call(std::string("{\"api\":1,\"request_id\":\"c\",\"op\":\"client.close\",")
                          + "\"client_id\":\"" + id + "\",\"session_epoch\":\"" + g_epoch + "\"}");
        CHECK(ok(c));
    }

    // Wrong epoch -> session_changed.
    e = call(std::string("{\"api\":1,\"request_id\":\"c\",\"op\":\"devices.list\",")
             + "\"client_id\":\"" + g_client + "\",\"session_epoch\":\"nope\"}");
    CHECK(err_code(e) == "session_changed");

    // Unknown client -> client_expired.
    e = call(std::string("{\"api\":1,\"request_id\":\"c\",\"op\":\"devices.list\",")
             + "\"client_id\":\"c999999\",\"session_epoch\":\"" + g_epoch + "\"}");
    CHECK(err_code(e) == "client_expired");

    // devices.list works with a live client (empty inventory initially).
    e = call(std::string("{\"api\":1,\"request_id\":\"c\",\"op\":\"devices.list\",")
             + "\"client_id\":\"" + g_client + "\",\"session_epoch\":\"" + g_epoch + "\"}");
    CHECK(ok(e));
    CHECK(e.v.find("result.devices").is_array());
}

// ---------------------------------------------------------------------------
// Inventory, watch.set, snapshot.get, ingest of the 7 lifecycle frames.
// ---------------------------------------------------------------------------
static const char* kDev = "01P00C490800259";

static std::string client_op(const char* op, const std::string& params)
{
    return std::string("{\"api\":1,\"request_id\":\"c\",\"op\":\"") + op +
           "\",\"client_id\":\"" + g_client + "\",\"session_epoch\":\"" + g_epoch +
           "\"" + params + "}";
}

static void test_devices_watch_snapshot()
{
    // Authorized inventory from the cloud device list.
    obn::queue::note_devices_from_cloud(
        "{\"devices\":[{\"dev_id\":\"" + std::string(kDev) +
        "\",\"dev_name\":\"P1S\",\"dev_product_name\":\"Bambu Lab P1S\"}]}");

    Envelope e = call(client_op("devices.list", ""));
    CHECK(ok(e));
    const json::Array& devs = e.v.find("result.devices").as_array();
    CHECK(devs.size() == 1);
    CHECK(devs[0].find("device_id").as_string() == kDev);
    CHECK(devs[0].find("name").as_string() == "P1S");

    // watch.set: unknown device -> device_unavailable, watch unchanged.
    e = call(client_op("watch.set", ",\"params\":{\"device_ids\":[\"nope\"]}"));
    CHECK(err_code(e) == "device_unavailable");

    // Duplicate id rejected.
    e = call(client_op("watch.set",
                       ",\"params\":{\"device_ids\":[\"" + std::string(kDev) +
                       "\",\"" + kDev + "\"]}"));
    CHECK(err_code(e) == "invalid_request");

    // Valid watch: echo, cursor, one printer.
    e = call(client_op("watch.set",
                       ",\"params\":{\"device_ids\":[\"" + std::string(kDev) + "\"]}"));
    CHECK(ok(e));
    CHECK(e.v.find("result.cursor").as_string().find("e") == 0);
    CHECK(e.v.find("result.printers").as_array().size() == 1);

    // Ingest the 7 vendored frames for this device.
    for (const char* f : kFrames) {
        std::string body;
        if (!read_fixture(f, body)) continue;
        obn::queue::ingest_frame(kDev, body);
    }

    // Snapshot reflects merged state after 06 (FINISH, 100%).
    e = call(client_op("snapshot.get",
                       ",\"params\":{\"device_ids\":[\"" + std::string(kDev) + "\"]}"));
    CHECK(ok(e));
    const json::Value& p = e.v.find("result.printers").as_array()[0];
    CHECK(p.find("device_id").as_string() == kDev);
    CHECK(p.find("name").as_string() == "P1S");
    CHECK(p.find("online").as_bool() == true);
    CHECK(p.find("state").as_string() == "idle");
    CHECK(p.find("job.state").as_string() == "completed");
    CHECK(p.find("job.progress_percent").as_number() == 100);
    // Display-only layer counters: 06 set layer_num 137, total_layer_num
    // 137 came from the pushall and survives the deltas.
    CHECK(p.find("job.layer_num").as_number() == 137);
    CHECK(p.find("job.total_layer_num").as_number() == 137);
    CHECK(p.find("temperature.nozzle_c").as_number() == 220.2);
    CHECK(p.find("nozzle_diameter").as_number() == 0.4);
    CHECK(p.find("status_age_ms").is_number());

    // Per-printer command support advertises the capability-gated
    // supply "none" mode alongside ams/external.
    const json::Array& sm = p.find("command_support.supply_modes").as_array();
    CHECK(sm.size() == 3);
    CHECK(sm[0].as_string() == "ams");
    CHECK(sm[2].as_string() == "none");

    // snapshot.get for a device outside the watch set.
    e = call(client_op("snapshot.get", ",\"params\":{\"device_ids\":[\"other\"]}"));
    CHECK(err_code(e) == "device_unavailable");

    // Non-push_status frames are ignored by ingest.
    obn::queue::ingest_frame(kDev, "{\"print\":{\"command\":\"other\"}}");
    e = call(client_op("snapshot.get",
                       ",\"params\":{\"device_ids\":[\"" + std::string(kDev) + "\"]}"));
    CHECK(ok(e));
}

// ---------------------------------------------------------------------------
// events.poll: cursor semantics, rate limit, watch filtering.
// ---------------------------------------------------------------------------
static std::string g_cursor; // cursor from watch.set (tail at that moment)

static void test_events_poll()
{
    // Fresh watch -> cursor at the current tail; poll rate limit resets.
    Envelope e = call(client_op("watch.set",
                                ",\"params\":{\"device_ids\":[\"" + std::string(kDev) + "\"]}"));
    CHECK(ok(e));
    g_cursor = e.v.find("result.cursor").as_string();

    // Two state changes -> at least two events (printer.status each,
    // job.state on the PAUSE transition).
    obn::queue::ingest_frame(kDev,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,\"mc_percent\":42}}");
    obn::queue::ingest_frame(kDev,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,\"gcode_state\":\"PAUSE\"}}");

    // limit=1 -> one event and has_more.
    e = call(client_op("events.poll",
                       ",\"params\":{\"cursor\":\"" + g_cursor + "\",\"limit\":1}"));
    CHECK(ok(e));
    CHECK(e.v.find("result.events").as_array().size() == 1);
    CHECK(e.v.find("result.has_more").as_bool() == true);
    const std::string next = e.v.find("result.next_cursor").as_string();
    CHECK(next != g_cursor);

    // Immediate second poll -> busy (retryable), poll_min_interval_ms.
    e = call(client_op("events.poll",
                       ",\"params\":{\"cursor\":\"" + next + "\",\"limit\":64}"));
    CHECK(err_code(e) == "busy");
    CHECK(e.v.find("error.retryable").as_bool() == true);

    // Reset the rate limit via watch.set, then drain the rest.
    e = call(client_op("watch.set",
                        ",\"params\":{\"device_ids\":[\"" + std::string(kDev) + "\"]}"));
    CHECK(ok(e));
    e = call(client_op("events.poll",
                       ",\"params\":{\"cursor\":\"" + next + "\",\"limit\":64}"));
    CHECK(ok(e));
    CHECK(e.v.find("result.events").as_array().size() >= 1);
    CHECK(e.v.find("result.has_more").as_bool() == false);

    // watch.set also resets the rate limit before the establish poll.
    e = call(client_op("watch.set",
                        ",\"params\":{\"device_ids\":[\"" + std::string(kDev) + "\"]}"));
    CHECK(ok(e));

    // Establish (null cursor) -> empty live tail, no history.
    e = call(client_op("events.poll", ",\"params\":{\"cursor\":null,\"limit\":64}"));
    CHECK(ok(e));
    CHECK(e.v.find("result.events").as_array().empty());
    g_cursor = e.v.find("result.next_cursor").as_string();
    CHECK(g_cursor.find("e") == 0);

    // Cursor validation. Format errors are caught before the rate limit;
    // the ahead-of-stream check sits behind it, so reset first.
    e = call(client_op("events.poll", ",\"params\":{\"cursor\":\"bogus\",\"limit\":64}"));
    CHECK(err_code(e) == "invalid_request");
    e = call(client_op("events.poll", ",\"params\":{\"cursor\":\"e99999999999999999999999\",\"limit\":64}"));
    CHECK(err_code(e) == "invalid_request");
    e = call(client_op("watch.set",
                        ",\"params\":{\"device_ids\":[\"" + std::string(kDev) + "\"]}"));
    CHECK(ok(e));
    e = call(client_op("events.poll", ",\"params\":{\"cursor\":\"e999999999\",\"limit\":64}"));
    CHECK(err_code(e) == "invalid_request");
    e = call(client_op("events.poll", ",\"params\":{\"cursor\":\"" + g_cursor + "\",\"limit\":0}"));
    CHECK(err_code(e) == "invalid_request");

    // Events for a device nobody watches are filtered: poll after a
    // non-watched device ingests must not surface them.
    e = call(client_op("watch.set", ",\"params\":{\"device_ids\":[]}"));
    CHECK(ok(e));
    obn::queue::ingest_frame("unwatched-dev",
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,\"gcode_state\":\"RUNNING\"}}");
    e = call(client_op("events.poll",
                       ",\"params\":{\"cursor\":\"" + g_cursor + "\",\"limit\":64}"));
    CHECK(ok(e));
    const json::Array& evs = e.v.find("result.events").as_array();
    for (const auto& ev : evs)
        CHECK(ev.find("data.device_id").as_string() != "unwatched-dev");
}

// ---------------------------------------------------------------------------
// Session purge (issue #13): epoch bump, inventory/watch cleared,
// stale epoch rejected, old cursor still delivers the session.changed event.
// ---------------------------------------------------------------------------
static void test_session_purge()
{
    // The purge under test: clears devices/inventory/events/watch sets,
    // bumps session_epoch, pushes session.changed(reason=logout).
    obn::queue::note_session_changed("logout");

    Envelope e = call(req("capabilities", "", "p1"));
    CHECK(ok(e));
    const std::string old_epoch = g_epoch;
    g_epoch = e.v.find("session_epoch").as_string();
    CHECK(g_epoch != old_epoch);

    // Stale epoch rejected on every client-scoped op.
    e = call(std::string("{\"api\":1,\"request_id\":\"c\",\"op\":\"devices.list\",")
             + "\"client_id\":\"" + g_client + "\",\"session_epoch\":\"" + old_epoch + "\"}");
    CHECK(err_code(e) == "session_changed");

    // Inventory purged.
    e = call(client_op("devices.list", ""));
    CHECK(ok(e));
    CHECK(e.v.find("result.devices").as_array().empty());

    // Watch set purged: re-watch needs a known device again.
    e = call(client_op("watch.set",
                       ",\"params\":{\"device_ids\":[\"" + std::string(kDev) + "\"]}"));
    CHECK(err_code(e) == "device_unavailable");

    // Empty watch is valid and resets the poll rate limit.
    e = call(client_op("watch.set", ",\"params\":{\"device_ids\":[]}"));
    CHECK(ok(e));

    // The cursor taken before the purge is exactly min_valid_seq, so it
    // still resolves and delivers the session.changed event.
    e = call(client_op("events.poll",
                       ",\"params\":{\"cursor\":\"" + g_cursor + "\",\"limit\":64}"));
    CHECK(ok(e));
    const json::Array& evs = e.v.find("result.events").as_array();
    CHECK(evs.size() == 1);
    CHECK(evs[0].find("kind").as_string() == "session.changed");
    CHECK(evs[0].find("data.reason").as_string() == "logout");

    // Reset the rate limit; the poll checks it before cursor validation.
    e = call(client_op("watch.set", ",\"params\":{\"device_ids\":[]}"));
    CHECK(ok(e));

    // A cursor behind the purge point is expired.
    e = call(client_op("events.poll", ",\"params\":{\"cursor\":\"e1\",\"limit\":64}"));
    CHECK(err_code(e) == "cursor_expired");

    // Client close still works after the purge; a second close fails.
    e = call(client_op("client.close", ""));
    CHECK(ok(e));
    e = call(client_op("client.close", ""));
    CHECK(err_code(e) == "client_expired");
    g_client.clear();
}

// ---------------------------------------------------------------------------
// obn_read_text_file (issue #17): probe, read, offset, error codes.
// ---------------------------------------------------------------------------
extern "C" long long obn_read_text_file(const char* path,
                                        unsigned long long offset,
                                        char* out,
                                        unsigned int out_capacity);

static void test_read_text_file()
{
    namespace fs = std::filesystem;
    const fs::path p = fs::temp_directory_path() / "obn_queue_api_read_test.txt";
    {
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f << "hello queue api";
    }
    const std::string path = p.string();

    // Probe: null out -> size.
    CHECK(obn_read_text_file(path.c_str(), 0, nullptr, 0) == 15);
    // Read prefix.
    {
        char buf[16] = {};
        CHECK(obn_read_text_file(path.c_str(), 0, buf, 5) == 5);
        CHECK(std::string(buf, 5) == "hello");
    }
    // Read from offset.
    {
        char buf[16] = {};
        CHECK(obn_read_text_file(path.c_str(), 6, buf, 16) == 9);
        CHECK(std::string(buf, 9) == "queue api");
    }
    // Offset at/past EOF -> 0, not an error.
    {
        char buf[4] = {};
        CHECK(obn_read_text_file(path.c_str(), 15, buf, 4) == 0);
        CHECK(obn_read_text_file(path.c_str(), 99, buf, 4) == 0);
    }
    // Missing file -> -2; bad args -> -1.
    CHECK(obn_read_text_file("no/such/file.conf", 0, nullptr, 0) == -2);
    CHECK(obn_read_text_file(nullptr, 0, nullptr, 0) == -1);
    CHECK(obn_read_text_file("", 0, nullptr, 0) == -1);

    std::error_code ec;
    fs::remove(p, ec);
}

// Full print command JSON for the mapping-shape checks below.
static std::string map_cmd(const std::string& supply,
                           const std::string& materials)
{
    return "{\"kind\":\"print\",\"device_id\":\"01P00C490800259\","
           "\"payload\":{\"file\":{\"path\":\"C:/map.3mf\",\"sha256\":\"" +
           std::string(64, '0') +
           "\",\"plate_index\":1},\"task_tag\":\"map\","
           "\"supply\":\"" + supply + "\",\"materials\":" + materials +
           ",\"options\":{\"bed_leveling\":false,"
           "\"flow_calibration\":false,\"timelapse\":false}}}";
}

// Legacy mapping shapes (ChenLei's stock-bridge compare fixtures): one
// amsDetailMapping element per project filament, holes stay -1 in the
// flat array and become {255,255} in amsMapping2, with {255,0}
// reserved for a real external selection.
static void test_mapping_outputs()
{
    std::string flat, snake, detail, err;

    // Real external selection: -1 flat, {255,0} snake, full detail.
    CHECK(obn::queue::test_build_mapping(
        map_cmd("external",
                "[{\"source_filament_id\":\"0\",\"slot_id\":\"external\","
                "\"type\":\"PETG\",\"profile_id\":\"GFG99\","
                "\"source_color\":\"#FAFAFAFF\","
                "\"target_color\":\"#FAFAFAFF\"}]"),
        &flat, &snake, &detail, &err));
    CHECK(flat == "[-1]");
    CHECK(snake == "[{\"ams_id\":255,\"slot_id\":0}]");
    CHECK(detail ==
          "[{\"ams\":-1,\"targetColor\":\"FAFAFAFF\","
          "\"filamentId\":\"GFG99\",\"filamentType\":\"PETG\","
          "\"sourceColor\":\"FAFAFAFF\"}]");

    // Single AMS tray: flat carries the linear slot ams*4+tray.
    CHECK(obn::queue::test_build_mapping(
        map_cmd("ams",
                "[{\"source_filament_id\":\"0\",\"slot_id\":\"ams-0-slot-3\","
                "\"type\":\"PETG\",\"profile_id\":\"GFG99\","
                "\"source_color\":\"#FAFAFAFF\","
                "\"target_color\":\"#FAFAFAFF\"}]"),
        &flat, &snake, &detail, &err));
    CHECK(flat == "[3]");
    CHECK(snake == "[{\"ams_id\":0,\"slot_id\":3}]");
    CHECK(detail ==
          "[{\"ams\":3,\"targetColor\":\"FAFAFAFF\","
          "\"filamentId\":\"GFG99\",\"filamentType\":\"PETG\","
          "\"sourceColor\":\"FAFAFAFF\"}]");

    // Sparse plate: only source filament 8 is selected. The 8 leading
    // holes stay -1 in flat, map to {255,255} (never the external
    // {255,0}) in snake, and each gets an empty detail element with no
    // sourceColor key.
    CHECK(obn::queue::test_build_mapping(
        map_cmd("ams",
                "[{\"source_filament_id\":\"8\",\"slot_id\":\"ams-0-slot-3\","
                "\"type\":\"PETG\",\"profile_id\":\"GFG99\","
                "\"source_color\":\"#FAFAFAFF\","
                "\"target_color\":\"#FAFAFAFF\"}]"),
        &flat, &snake, &detail, &err));
    CHECK(flat == "[-1,-1,-1,-1,-1,-1,-1,-1,3]");
    CHECK(snake ==
          "[{\"ams_id\":255,\"slot_id\":255},"
          "{\"ams_id\":255,\"slot_id\":255},"
          "{\"ams_id\":255,\"slot_id\":255},"
          "{\"ams_id\":255,\"slot_id\":255},"
          "{\"ams_id\":255,\"slot_id\":255},"
          "{\"ams_id\":255,\"slot_id\":255},"
          "{\"ams_id\":255,\"slot_id\":255},"
          "{\"ams_id\":255,\"slot_id\":255},"
          "{\"ams_id\":0,\"slot_id\":3}]");
    std::string want = "[";
    for (int i = 0; i < 8; ++i) {
        if (i) want += ',';
        want += "{\"ams\":-1,\"targetColor\":\"\","
                "\"filamentId\":\"\",\"filamentType\":\"\"}";
    }
    want += ",{\"ams\":3,\"targetColor\":\"FAFAFAFF\","
            "\"filamentId\":\"GFG99\",\"filamentType\":\"PETG\","
            "\"sourceColor\":\"FAFAFAFF\"}]";
    CHECK(detail == want);
}

// ---------------------------------------------------------------------------
// Stage-3 command.submit / command.get / job.get (issue #16): validation,
// signed-out fail-closed, durable dedup/replay/conflict, lane serialization,
// job binding, and worker pre-dispatch file failures.
// ---------------------------------------------------------------------------
#include <chrono>
#include <thread>

static std::string print_cmd(const std::string& dev, const std::string& path,
                             const std::string& sha, const char* tag = "t-queue-test")
{
    return "{\"kind\":\"print\",\"device_id\":\"" + dev + "\",\"payload\":{"
           "\"file\":{\"path\":\"" + path + "\",\"sha256\":\"" + sha +
           "\",\"plate_index\":1},"
           "\"task_tag\":\"" + std::string(tag) + "\",\"supply\":\"external\","
           "\"materials\":[{\"source_filament_id\":\"0\",\"slot_id\":\"external\","
           "\"type\":\"PLA\",\"profile_id\":\"p0\","
           "\"source_color\":\"#FF0000\",\"target_color\":\"#FF0000\"}],"
           "\"options\":{\"bed_leveling\":false,\"flow_calibration\":false,"
           "\"timelapse\":false}}}";
}

// command.submit for supply "none": empty materials, options false.
static std::string none_cmd(const std::string& dev, const std::string& path,
                            const std::string& sha, bool bad_opt = false)
{
    return "{\"kind\":\"print\",\"device_id\":\"" + dev + "\",\"payload\":{"
           "\"file\":{\"path\":\"" + path + "\",\"sha256\":\"" + sha +
           "\",\"plate_index\":1},"
           "\"task_tag\":\"t-none\",\"supply\":\"none\",\"materials\":[],"
           "\"options\":{\"bed_leveling\":" +
           std::string(bad_opt ? "true" : "false") +
           ",\"flow_calibration\":false,\"timelapse\":false}}}";
}

static std::uint32_t crc32_bytes(const std::string& s)
{
    std::uint32_t crc = 0xFFFFFFFFu;
    for (unsigned char c : s) {
        crc ^= c;
        for (int i = 0; i < 8; ++i)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

// Minimal single-entry STORED zip carrying one plate gcode entry: local
// header, central directory, EOCD (sizes always from the central
// directory; zip::read_entry verifies the CRC-32 below).
static void write_min_plate_zip(const std::filesystem::path& p,
                                const std::string&           entry,
                                const std::string&           body)
{
    const std::uint32_t crc  = crc32_bytes(body);
    const std::uint32_t size = static_cast<std::uint32_t>(body.size());
    const std::uint16_t nlen = static_cast<std::uint16_t>(entry.size());
    std::string out;
    auto u16 = [&](std::uint16_t v) {
        out.push_back(static_cast<char>(v & 0xFF));
        out.push_back(static_cast<char>((v >> 8) & 0xFF));
    };
    auto u32 = [&](std::uint32_t v) {
        u16(static_cast<std::uint16_t>(v & 0xFFFF));
        u16(static_cast<std::uint16_t>((v >> 16) & 0xFFFF));
    };
    u32(0x04034b50); u16(20); u16(0); u16(0); u16(0); u16(0);
    u32(crc); u32(size); u32(size); u16(nlen); u16(0);
    out += entry;
    out += body;
    const std::uint32_t cd_off = static_cast<std::uint32_t>(out.size());
    u32(0x02014b50); u16(20); u16(20); u16(0); u16(0); u16(0); u16(0);
    u32(crc); u32(size); u32(size); u16(nlen); u16(0); u16(0); u16(0);
    u16(0); u32(0); u32(0);
    out += entry;
    const std::uint32_t cd_size =
        static_cast<std::uint32_t>(out.size()) - cd_off;
    u32(0x06054b50); u16(0); u16(0); u16(1); u16(1);
    u32(cd_size); u32(cd_off); u16(0);
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(out.data(), static_cast<std::streamsize>(out.size()));
}

// Poll command.get until the receipt leaves "accepted" (worker threads run
// detached); returns the last observed state, "" on timeout.
static std::string wait_receipt_state(const std::string& key,
                                      const std::string& scope, int max_ms)
{
    std::string last;
    for (int waited = 0; waited < max_ms; waited += 25) {
        Envelope e = call(client_op(
            "command.get",
            ",\"params\":{\"submission_scope\":\"" + scope +
                "\",\"idempotency_key\":\"" + key + "\"}"));
        if (ok(e)) {
            last = e.v.find("result.state").as_string();
            if (last != "accepted") return last;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    return last;
}

static void test_commands()
{
    namespace fs = std::filesystem;
    const fs::path cdir = fs::temp_directory_path() / "obn_queue_cmd_test";
    std::error_code ec;
    fs::remove_all(cdir, ec);
    fs::create_directories(cdir, ec);

    // Live client (the purge test closed the previous one).
    Envelope e = call(req("client.open",
                          ",\"params\":{\"name\":\"q3\",\"lease_seconds\":60}", "q1"));
    CHECK(ok(e));
    g_client = e.v.find("result.client_id").as_string();
    g_epoch  = e.v.find("session_epoch").as_string();
    CHECK(!g_client.empty());

    obn::queue::note_devices_from_cloud(
        "{\"devices\":[{\"dev_id\":\"" + std::string(kDev) +
        "\",\"dev_name\":\"P1S\",\"dev_product_name\":\"Bambu Lab P1S\"},"
        "{\"dev_id\":\"01P00C490800260\",\"dev_name\":\"P1S-2\","
        "\"dev_product_name\":\"Bambu Lab P1S\"}]}");

    // Deterministic busy state for the accept-path checks below.
    obn::queue::ingest_frame(kDev,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,\"gcode_state\":\"RUNNING\"}}");

    const std::string kDev2 = "01P00C490800260";
    const std::string sha0(64, '0');
    const std::string key1 = "stage3-key-00000001";
    const std::string key2 = "stage3-key-00000002";
    const std::string key4 = "stage3-key-00000004";
    const std::string key5 = "stage3-key-00000005";
    const std::string key6 = "stage3-key-00000006";

    auto submit = [&](const std::string& params) {
        return call(client_op("command.submit", ",\"params\":" + params));
    };

    // --- Request validation (no store needed). ---
    e = submit("{\"submission_scope\":\"s\",\"command\":{}}");
    CHECK(err_code(e) == "invalid_request"); // missing idempotency_key
    e = submit("{\"submission_scope\":\"s\",\"idempotency_key\":\"short\","
               "\"command\":{}}");
    CHECK(err_code(e) == "invalid_request"); // key < 16 chars
    e = submit("{\"submission_scope\":\"s\",\"idempotency_key\":\"" + key1 +
               "\",\"command\":{\"kind\":\"skip_objects\",\"device_id\":\"" +
               kDev + "\"}}");
    CHECK(err_code(e) == "not_supported");
    {
        // supply "none" now parses; print_cmd's non-empty materials
        // fails the empty-materials rule instead of not_supported.
        std::string cmd = print_cmd(kDev, "C:/none.gcode", sha0);
        const auto pos  = cmd.find("\"supply\":\"external\"");
        cmd.replace(pos, 19, "\"supply\":\"none\"");
        e = submit("{\"submission_scope\":\"s\",\"idempotency_key\":\"" + key1 +
                   "\",\"command\":" + cmd + "}");
        CHECK(err_code(e) == "invalid_request");
    }
    e = submit("{\"submission_scope\":\"s\",\"idempotency_key\":\"" + key1 +
               "\",\"command\":" + print_cmd("ghost-dev", "C:/none.gcode", sha0) + "}");
    CHECK(err_code(e) == "invalid_request"); // unknown device

    // --- Signed out: submission scope is null, submit fails closed. ---
    e = call(req("capabilities", "", "q2"));
    CHECK(ok(e));
    CHECK(e.v.find("result.submission.scope").is_null());
    e = submit("{\"submission_scope\":\"s\",\"idempotency_key\":\"" + key1 +
               "\",\"command\":" + print_cmd(kDev, "C:/none.gcode", sha0) + "}");
    CHECK(err_code(e) == "signed_out");
    CHECK(e.v.find("error.retryable").as_bool() == true);

    // --- Session injected, dispatch suppressed for accept-path checks. ---
    obn::queue::test_set_command_session("u_queue_test", cdir.string());
    obn::queue::test_set_dispatch_enabled(false);

    e = call(req("capabilities", "", "q3"));
    CHECK(ok(e));
    const std::string scope = e.v.find("result.submission.scope").as_string();
    CHECK(!scope.empty());

    // Busy printer (RUNNING frame above) rejected before reserving.
    e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
               key1 + "\",\"command\":" + print_cmd(kDev, "C:/none.gcode", sha0) + "}");
    CHECK(err_code(e) == "busy");
    CHECK(e.v.find("error.retryable").as_bool() == true);

    // Wrong scope.
    e = submit("{\"submission_scope\":\"wrong-scope-1\",\"idempotency_key\":\"" +
               key1 + "\",\"command\":" + print_cmd(kDev, "C:/none.gcode", sha0) + "}");
    CHECK(err_code(e) == "submission_scope_changed");

    // IDLE now: first acceptance.
    obn::queue::ingest_frame(kDev,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,\"gcode_state\":\"IDLE\"}}");
    e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
               key1 + "\",\"command\":" + print_cmd(kDev, "C:/none.gcode", sha0) + "}");
    CHECK(ok(e));
    const std::string cid = e.v.find("result.command_id").as_string();
    const std::string jid = e.v.find("result.job_id").as_string();
    CHECK(!cid.empty());
    CHECK(jid.rfind("job-", 0) == 0);
    CHECK(e.v.find("result.state").as_string() == "accepted");
    CHECK(e.v.find("result.dispatch").as_string() == "not_sent");
    CHECK(e.v.find("result.kind").as_string() == "print");
    CHECK(e.v.find("result.device_id").as_string() == kDev);
    CHECK(!e.v.find("result.accepted_at").as_string().empty());
    CHECK(e.v.find("result.accepted_at").as_string() ==
          e.v.find("result.updated_at").as_string());
    CHECK(e.v.find("result.error").is_null());

    // Replay: identical payload returns the original identity.
    Envelope r = submit("{\"submission_scope\":\"" + scope +
                        "\",\"idempotency_key\":\"" + key1 +
                        "\",\"command\":" + print_cmd(kDev, "C:/none.gcode", sha0) + "}");
    CHECK(ok(r));
    CHECK(r.v.find("result.command_id").as_string() == cid);
    CHECK(r.v.find("result.job_id").as_string() == jid);

    // Same key, different payload -> conflict, no new receipt.
    e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
               key1 + "\",\"command\":" + print_cmd(kDev, "C:/none.gcode", sha0, "other-tag") + "}");
    CHECK(err_code(e) == "idempotency_conflict");

    // Lane held by key1: a second print for the same device is busy.
    e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
               key2 + "\",\"command\":" + print_cmd(kDev, "C:/none.gcode", sha0) + "}");
    CHECK(err_code(e) == "busy");

    // command.get: the receipt, an unknown key, and a wrong scope.
    e = call(client_op("command.get",
                       ",\"params\":{\"submission_scope\":\"" + scope +
                           "\",\"idempotency_key\":\"" + key1 + "\"}"));
    CHECK(ok(e));
    CHECK(e.v.find("result.command_id").as_string() == cid);
    CHECK(e.v.find("result.state").as_string() == "accepted");
    e = call(client_op("command.get",
                       ",\"params\":{\"submission_scope\":\"" + scope +
                           "\",\"idempotency_key\":\"stage3-key-99999999\"}"));
    CHECK(err_code(e) == "not_found");
    e = call(client_op("command.get",
                       ",\"params\":{\"submission_scope\":\"nope-scope-x\","
                       "\"idempotency_key\":\"" + key1 + "\"}"));
    CHECK(err_code(e) == "submission_scope_changed");

    // job.get binds the print receipt through its job id.
    e = call(client_op("job.get",
                       ",\"params\":{\"submission_scope\":\"" + scope +
                           "\",\"device_id\":\"" + kDev +
                           "\",\"job_id\":\"" + jid + "\"}"));
    CHECK(ok(e));
    CHECK(e.v.find("result.job.job_id").as_string() == jid);
    CHECK(e.v.find("result.job.state").as_string() == "pending");
    CHECK(e.v.find("result.job.terminal").is_null());
    e = call(client_op("job.get",
                       ",\"params\":{\"submission_scope\":\"" + scope +
                           "\",\"device_id\":\"" + kDev +
                           "\",\"job_id\":\"job-nonexistent\"}"));
    CHECK(err_code(e) == "not_found");

    // Controls bind expected_job_id to the live print receipt.
    e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
               "stage3-key-00000003\",\"command\":{\"kind\":\"pause\","
               "\"device_id\":\"" + kDev + "\",\"expected_job_id\":\"" + jid + "\"}}");
    CHECK(ok(e));
    CHECK(e.v.find("result.kind").as_string() == "pause");
    CHECK(e.v.find("result.state").as_string() == "accepted");
    e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
               "stage3-key-00000007\",\"command\":{\"kind\":\"stop\","
               "\"device_id\":\"" + kDev +
               "\",\"expected_job_id\":\"job-nonexistent\"}}");
    CHECK(err_code(e) == "job_mismatch");

    // --- Worker pre-dispatch failures (dispatch on, detached threads). ---
    obn::queue::test_set_dispatch_enabled(true);

    // Missing file -> unsafe_file, not_sent, lane released.
    e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
               key4 + "\",\"command\":" + print_cmd(kDev2, "C:/obn-no-such/no.gcode", sha0) + "}");
    CHECK(ok(e));
    CHECK(wait_receipt_state(key4, scope, 5000) == "failed");
    e = call(client_op("command.get",
                       ",\"params\":{\"submission_scope\":\"" + scope +
                           "\",\"idempotency_key\":\"" + key4 + "\"}"));
    CHECK(e.v.find("result.dispatch").as_string() == "not_sent");
    CHECK(e.v.find("result.error.code").as_string() == "unsafe_file");
    CHECK(e.v.find("result.error.retryable").as_bool() == false);

    // Existing file, wrong hash -> file_changed, lane released.
    {
        std::string fpath = (cdir / "payload.gcode").string();
        for (char& c : fpath)
            if (c == '\\') c = '/';
        {
            std::ofstream f(cdir / "payload.gcode", std::ios::binary | std::ios::trunc);
            f << "gcode content";
        }
        e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
                   key5 + "\",\"command\":" + print_cmd(kDev2, fpath, sha0) + "}");
        CHECK(ok(e));
        CHECK(wait_receipt_state(key5, scope, 5000) == "failed");
        e = call(client_op("command.get",
                           ",\"params\":{\"submission_scope\":\"" + scope +
                               "\",\"idempotency_key\":\"" + key5 + "\"}"));
        CHECK(e.v.find("result.error.code").as_string() == "file_changed");
    }

    // --- supply "none": validation + container integrity only. ---
    auto none_err = [&](const std::string& key) {
        Envelope g = call(client_op(
            "command.get",
            ",\"params\":{\"submission_scope\":\"" + scope +
                "\",\"idempotency_key\":\"" + key + "\"}"));
        return g.v.find("result.error.code").as_string();
    };
    auto submit_none = [&](const std::string& key, const std::string& path,
                           bool bad_opt) {
        return submit("{\"submission_scope\":\"" + scope +
                      "\",\"idempotency_key\":\"" + key +
                      "\",\"command\":" + none_cmd(kDev2, path, sha0, bad_opt) +
                      "}");
    };
    const std::string kKey9  = "stage3-key-00000009";
    const std::string kKey10 = "stage3-key-00000010";
    const std::string kKey11 = "stage3-key-00000011";
    const std::string kKey12 = "stage3-key-00000012";
    const std::string kKey13 = "stage3-key-00000013";
    const std::string kKey14 = "stage3-key-00000014";

    // Non-empty materials and a true calibration option reject at
    // validation (schema: empty materials, options all false).
    e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
               kKey9 + "\",\"command\":{\"kind\":\"print\",\"device_id\":\"" +
               kDev2 + "\",\"payload\":{\"file\":{\"path\":\"C:/none/x.3mf\","
               "\"sha256\":\"" + sha0 + "\",\"plate_index\":1},"
               "\"task_tag\":\"t9\",\"supply\":\"none\","
               "\"materials\":[{\"source_filament_id\":\"0\","
               "\"slot_id\":\"external\",\"type\":\"PLA\",\"profile_id\":\"p0\","
               "\"source_color\":\"#FF0000\",\"target_color\":\"#FF0000\"}],"
               "\"options\":{\"bed_leveling\":false,\"flow_calibration\":false,"
               "\"timelapse\":false}}}}");
    CHECK(err_code(e) == "invalid_request");
    e = submit_none(kKey10, "C:/none/x.3mf", true);
    CHECK(err_code(e) == "invalid_request");

    std::string paypath = (cdir / "payload.gcode").string();
    for (char& c : paypath)
        if (c == '\\') c = '/';

    // A valid container (the plate gcode entry the printer extracts)
    // passes the container check and fails only at the byte check, as
    // file_changed: the sha0 above is wrong for these bytes.
    std::string zipok = (cdir / "plate_ok.3mf").string();
    for (char& c : zipok)
        if (c == '\\') c = '/';
    write_min_plate_zip(cdir / "plate_ok.3mf", "Metadata/plate_1.gcode",
                        "G1 X10 Y10 F3000\n");
    e = submit_none(kKey11, zipok, false);
    CHECK(ok(e));
    CHECK(wait_receipt_state(kKey11, scope, 5000) == "failed");
    CHECK(none_err(kKey11) == "file_changed");

    // An existing non-archive and an archive without this plate's entry
    // fail the container check closed (content is never inspected).
    e = submit_none(kKey12, paypath, false);
    CHECK(ok(e));
    CHECK(wait_receipt_state(kKey12, scope, 5000) == "failed");
    CHECK(none_err(kKey12) == "unsafe_gcode");

    std::string zipp2 = (cdir / "plate_only2.3mf").string();
    for (char& c : zipp2)
        if (c == '\\') c = '/';
    write_min_plate_zip(cdir / "plate_only2.3mf", "Metadata/plate_2.gcode",
                        "G1 X10 Y10 F3000\n");
    e = submit_none(kKey13, zipp2, false);
    CHECK(ok(e));
    CHECK(wait_receipt_state(kKey13, scope, 5000) == "failed");
    CHECK(none_err(kKey13) == "unsafe_gcode");

    // An unreadable archive fails closed the same way.
    e = submit_none(kKey14, "C:/obn-no-such/no.gcode", false);
    CHECK(ok(e));
    CHECK(wait_receipt_state(kKey14, scope, 5000) == "failed");
    CHECK(none_err(kKey14) == "unsafe_gcode");

    // UTF-8 file paths: a narrow open misses non-ACP names and would
    // fail closed as unsafe_file, so reaching file_changed proves the
    // wide open (sha256_file_hex / zip::read_entry) found the file.
    const std::string kKey15 = "stage3-key-00000015";
    const std::string kKey16 = "stage3-key-00000016";
    const std::string kKey17 = "stage3-key-00000017";
    {
        const fs::path up = cdir / std::filesystem::u8path(
                              "\xe6\x8d\xa2\xe7\x9b\x98\xf0\x9f\x8c\xb8.gcode");
        {
            std::ofstream f(up, std::ios::binary | std::ios::trunc);
            f << "unicode gcode";
        }
        std::string upath = up.u8string();
        for (char& c : upath)
            if (c == '\\') c = '/';
        e = submit("{\"submission_scope\":\"" + scope +
                   "\",\"idempotency_key\":\"" + kKey15 +
                   "\",\"command\":" + print_cmd(kDev2, upath, sha0) + "}");
        CHECK(ok(e));
        CHECK(wait_receipt_state(kKey15, scope, 5000) == "failed");
        CHECK(none_err(kKey15) == "file_changed");

        // Same through the zip container check (supply "none").
        const fs::path uz = cdir / std::filesystem::u8path(
                             "plate-\xe6\xb5\x8b\xe8\xaf\x95\xf0\x9f\x8c\xb8.3mf");
        write_min_plate_zip(uz, "Metadata/plate_1.gcode", "G1 X10 Y10 F3000\n");
        std::string uzpath = uz.u8string();
        for (char& c : uzpath)
            if (c == '\\') c = '/';
        e = submit("{\"submission_scope\":\"" + scope +
                   "\",\"idempotency_key\":\"" + kKey16 +
                   "\",\"command\":" + none_cmd(kDev2, uzpath, sha0, false) + "}");
        CHECK(ok(e));
        CHECK(wait_receipt_state(kKey16, scope, 5000) == "failed");
        CHECK(none_err(kKey16) == "file_changed");

        // MAX_PATH: a >260-char absolute path only opens behind the
        // \\?\ prefix os::open_path adds.
        fs::path longp = cdir / "obn_long_path";
        for (int i = 0; i < 8; ++i)
            longp /= "seg" + std::to_string(i) + std::string(30, 'x');
        std::error_code lec;
        fs::create_directories(obn::os::open_path(longp.u8string()), lec);
        CHECK(!lec);
        {
            std::ofstream f(obn::os::open_path((longp / "deep.gcode").u8string()),
                            std::ios::binary | std::ios::trunc);
            f << "deep gcode";
        }
        std::string lpath = (longp / "deep.gcode").u8string();
        for (char& c : lpath)
            if (c == '\\') c = '/';
        e = submit("{\"submission_scope\":\"" + scope +
                   "\",\"idempotency_key\":\"" + kKey17 +
                   "\",\"command\":" + print_cmd(kDev2, lpath, sha0) + "}");
        CHECK(ok(e));
        CHECK(wait_receipt_state(kKey17, scope, 5000) == "failed");
        CHECK(none_err(kKey17) == "file_changed");
        fs::remove_all(obn::os::open_path((cdir / "obn_long_path").u8string()),
                       lec);
    }

    // Both worker failures released the kDev2 lane: a fresh key accepts.
    obn::queue::test_set_dispatch_enabled(false);
    e = submit("{\"submission_scope\":\"" + scope + "\",\"idempotency_key\":\"" +
               key6 + "\",\"command\":" + print_cmd(kDev2, "C:/none.gcode", sha0) + "}");
    CHECK(ok(e));

    obn::queue::test_clear_command_session();
    obn::queue::test_set_dispatch_enabled(true);
    fs::remove_all(cdir, ec);
}

// ---------------------------------------------------------------------------
// Stage-3 job correlation: receipt job id bound to printer frame evidence
// (docs/queue-api-v1-stage3 README "Job lifecycle and evidence").
// Dispatch is simulated through test_mark_dispatched (no SDK).
// ---------------------------------------------------------------------------
static void test_job_correlation()
{
    namespace fs = std::filesystem;
    const fs::path cdir = fs::temp_directory_path() / "obn_queue_corr_test";
    std::error_code ec;
    fs::remove_all(cdir, ec);
    fs::create_directories(cdir, ec);

    // Reuse the live client from test_commands (never closed).
    CHECK(!g_client.empty());

    const std::string kDevC = "01P00C490800270";
    obn::queue::note_devices_from_cloud(
        "{\"devices\":[{\"dev_id\":\"" + kDevC +
        "\",\"dev_name\":\"P1S-C\",\"dev_product_name\":\"Bambu Lab P1S\"}]}");
    obn::queue::ingest_frame(kDevC,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,\"gcode_state\":\"IDLE\"}}");

    obn::queue::test_set_command_session("u_queue_corr", cdir.string());
    obn::queue::test_set_dispatch_enabled(false);

    Envelope e = call(req("capabilities", "", "q5"));
    CHECK(ok(e));
    const std::string scope = e.v.find("result.submission.scope").as_string();
    CHECK(!scope.empty());

    e = call(client_op("watch.set",
                       ",\"params\":{\"device_ids\":[\"" + kDevC + "\"]}"));
    CHECK(ok(e));
    std::string cursor = e.v.find("result.cursor").as_string();

    const std::string sha0(64, '0');
    const std::string keyA = "stage3-corr-key-0001";
    const std::string keyB = "stage3-corr-key-0002";

    auto submit = [&](const std::string& key) {
        return call(client_op(
            "command.submit",
            ",\"params\":{\"submission_scope\":\"" + scope +
                "\",\"idempotency_key\":\"" + key + "\",\"command\":" +
                print_cmd(kDevC, "C:/none.gcode", sha0) + "}"));
    };
    auto job_get = [&](const std::string& jid) {
        return call(client_op(
            "job.get",
            ",\"params\":{\"submission_scope\":\"" + scope +
                "\",\"device_id\":\"" + kDevC + "\",\"job_id\":\"" + jid +
                "\"}"));
    };
    auto snapshot = [&]() {
        return call(client_op(
            "snapshot.get", ",\"params\":{\"device_ids\":[\"" + kDevC + "\"]}"));
    };

    // Job A: accepted, then a confirmed dispatch (simulated).
    e = submit(keyA);
    CHECK(ok(e));
    const std::string jidA = e.v.find("result.job_id").as_string();
    CHECK(jidA.rfind("job-", 0) == 0);
    obn::queue::test_mark_dispatched(kDevC, keyA);

    // Dispatch acknowledged, no frame yet: receipt-derived, no job_key.
    e = job_get(jidA);
    CHECK(ok(e));
    CHECK(e.v.find("result.job.state").as_string() == "printing");
    CHECK(e.v.find("result.job.job_key").is_null());
    CHECK(e.v.find("result.job.terminal").is_null());

    // A frame with the printer's native task_id correlates.
    obn::queue::ingest_frame(kDevC,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,"
        "\"gcode_state\":\"RUNNING\",\"mc_percent\":42,"
        "\"task_id\":\"task-corr-a\"}}");
    e = job_get(jidA);
    CHECK(ok(e));
    CHECK(e.v.find("result.job.state").as_string() == "printing");
    CHECK(e.v.find("result.job.job_key").as_string() == "task-corr-a");
    CHECK(e.v.find("result.job.started_at").is_string());
    CHECK(e.v.find("result.job.terminal").is_null());

    // Terminal frame: correlated completed outcome.
    obn::queue::ingest_frame(kDevC,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,"
        "\"gcode_state\":\"FINISH\",\"mc_percent\":100,"
        "\"task_id\":\"task-corr-a\"}}");
    e = job_get(jidA);
    CHECK(ok(e));
    CHECK(e.v.find("result.job.state").as_string() == "completed");
    CHECK(e.v.find("result.job.job_key").as_string() == "task-corr-a");
    CHECK(e.v.find("result.job.terminal.state").as_string() == "completed");
    CHECK(e.v.find("result.job.terminal.correlation").as_string() == "matched");
    CHECK(e.v.find("result.job.terminal.source").as_string() == "printer_report");
    CHECK(e.v.find("result.job.terminal.error_code").as_number() == 0);
    CHECK(e.v.find("result.job.terminal.quiescent").as_bool() == true);
    CHECK(e.v.find("result.job.terminal.observed_at").is_string());

    // Post-release snapshot still correlates through the native task_id.
    e = snapshot();
    CHECK(ok(e));
    {
        const json::Value& p = e.v.find("result.printers").as_array()[0];
        CHECK(p.find("job.job_id").as_string() == jidA);
        CHECK(p.find("job.state").as_string() == "completed");
        CHECK(p.find("job.terminal.correlation").as_string() == "matched");
    }

    // Job B on the freed lane: a second, independent correlation.
    e = submit(keyB);
    CHECK(ok(e));
    const std::string jidB = e.v.find("result.job_id").as_string();
    CHECK(jidB != jidA);
    obn::queue::test_mark_dispatched(kDevC, keyB);
    obn::queue::ingest_frame(kDevC,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,"
        "\"gcode_state\":\"RUNNING\",\"mc_percent\":7,"
        "\"task_id\":\"task-corr-b\"}}");

    e = job_get(jidB);
    CHECK(ok(e));
    CHECK(e.v.find("result.job.state").as_string() == "printing");
    CHECK(e.v.find("result.job.job_key").as_string() == "task-corr-b");
    // Job A never regresses to job B's frames.
    e = job_get(jidA);
    CHECK(ok(e));
    CHECK(e.v.find("result.job.state").as_string() == "completed");

    // One poll carries every correlated job.state / printer.status.
    e = call(client_op("events.poll",
                       ",\"params\":{\"cursor\":\"" + cursor +
                           "\",\"limit\":64}"));
    CHECK(ok(e));
    {
        int  seen_a_print = 0, seen_a_done = 0, seen_b_print = 0;
        bool a_print_no_terminal = false, a_done_matched = false;
        bool a_done_err_zero = false, a_done_quiescent = false;
        int  seen_b_status = 0;
        for (const json::Value& ev : e.v.find("result.events").as_array()) {
            const std::string kind = ev.find("kind").as_string();
            if (kind == "job.state") {
                const json::Value& job = ev.find("data.job");
                const std::string  jid = job.find("job_id").as_string();
                const std::string  st  = job.find("state").as_string();
                if (jid == jidA && st == "printing") {
                    ++seen_a_print;
                    a_print_no_terminal = job.find("terminal").is_null();
                } else if (jid == jidA && st == "completed") {
                    ++seen_a_done;
                    a_done_matched =
                        job.find("terminal.correlation").as_string() == "matched";
                    a_done_err_zero =
                        job.find("terminal.error_code").as_number() == 0;
                    a_done_quiescent = job.find("terminal.quiescent").as_bool();
                } else if (jid == jidB && st == "printing") {
                    ++seen_b_print;
                }
            } else if (kind == "printer.status") {
                if (ev.find("data.job.job_id").as_string() == jidB)
                    ++seen_b_status;
            }
        }
        CHECK(seen_a_print == 1);
        CHECK(seen_a_done == 1);
        CHECK(seen_b_print == 1);
        CHECK(a_print_no_terminal);
        CHECK(a_done_matched);
        CHECK(a_done_err_zero);
        CHECK(a_done_quiescent);
        CHECK(seen_b_status >= 1);
    }

    // IDLE after a seen job releases the lane with an unknown outcome.
    obn::queue::ingest_frame(kDevC,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,\"gcode_state\":\"IDLE\"}}");
    e = job_get(jidB);
    CHECK(ok(e));
    CHECK(e.v.find("result.job.state").as_string() == "unknown");
    CHECK(e.v.find("result.job.terminal").is_null());

    // An uncorrelated (external) job never carries a job id.
    e = call(client_op("watch.set",
                       ",\"params\":{\"device_ids\":[\"" + kDevC + "\"]}"));
    CHECK(ok(e));
    cursor = e.v.find("result.cursor").as_string();
    obn::queue::ingest_frame(kDevC,
        "{\"print\":{\"command\":\"push_status\",\"msg\":1,"
        "\"gcode_state\":\"RUNNING\",\"mc_percent\":3,"
        "\"task_id\":\"task-ext-9\"}}");
    e = snapshot();
    CHECK(ok(e));
    {
        const json::Value& p = e.v.find("result.printers").as_array()[0];
        CHECK(p.find("job.state").as_string() == "printing");
        CHECK(!p.find("job.job_id").is_string());
    }
    e = call(client_op("events.poll",
                       ",\"params\":{\"cursor\":\"" + cursor +
                           "\",\"limit\":64}"));
    CHECK(ok(e));
    {
        bool ext_job_event = false, ext_uncorrelated = false;
        for (const json::Value& ev : e.v.find("result.events").as_array()) {
            if (ev.find("kind").as_string() != "job.state") continue;
            ext_job_event      = true;
            ext_uncorrelated   = !ev.find("data.job.job_id").is_string();
        }
        CHECK(ext_job_event);
        CHECK(ext_uncorrelated);
    }

    // The external frame never touches job A or B.
    e = job_get(jidA);
    CHECK(ok(e));
    CHECK(e.v.find("result.job.state").as_string() == "completed");
    e = job_get(jidB);
    CHECK(ok(e));
    CHECK(e.v.find("result.job.state").as_string() == "unknown");

    obn::queue::test_clear_command_session();
    obn::queue::test_set_dispatch_enabled(true);
    fs::remove_all(cdir, ec);
}

// ---------------------------------------------------------------------------
// A refused project_file is re-sent only for our own recent print, once; and
// a print only goes on while its printer is free.
// ---------------------------------------------------------------------------
static void test_rescue_claim()
{
    namespace fs = std::filesystem;
    const fs::path cdir = fs::temp_directory_path() / "obn_queue_rescue_test";
    std::error_code ec;
    fs::remove_all(cdir, ec);
    fs::create_directories(cdir, ec);

    const std::string kDevR = "01P00C490800271";
    auto frame = [&](const char* gcode) {
        obn::queue::ingest_frame(kDevR,
            "{\"print\":{\"command\":\"push_status\",\"msg\":1,\"gcode_state\":\"" +
            std::string(gcode) + "\"}}");
    };
    CHECK(!obn::queue::ready_for_print(kDevR)); // never seen
    frame("FINISH");
    CHECK(obn::queue::ready_for_print(kDevR));
    frame("SOMETHING_NEW");
    CHECK(!obn::queue::ready_for_print(kDevR)); // not known to be idle
    frame("FINISH");
    const auto quiet = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    CHECK(!obn::queue::ready_for_print(kDevR, quiet)); // frames stopped

    obn::queue::test_set_command_session("u_queue_rescue", cdir.string());
    obn::queue::test_set_dispatch_enabled(false);
    Envelope e = call(req("capabilities", "", "q6"));
    const std::string scope = e.v.find("result.submission.scope").as_string();
    auto send = [&](const std::string& key, const char* tag) {
        e = call(client_op(
            "command.submit",
            ",\"params\":{\"submission_scope\":\"" + scope +
                "\",\"idempotency_key\":\"" + key + "\",\"command\":" +
                print_cmd(kDevR, "C:/none.gcode", std::string(64, '0'), tag) + "}"));
        CHECK(ok(e));
    };

    send("stage3-rescue-key-01", "PB-1");
    CHECK(!obn::queue::claim_rescue(kDevR, "PB-1")); // accepted, not sent yet
    obn::queue::test_mark_dispatched(kDevR, "stage3-rescue-key-01");
    frame("FINISH"); // the last print's state; releases the lane, not the claim
    CHECK(!obn::queue::claim_rescue("01P00C490800270", "PB-1"));
    auto refused = [&](const std::string& name) { // the printer's report of a refused print
        return obn::Agent::refused_print_to_resend(kDevR,
            "{\"print\":{\"command\":\"project_file\",\"err_code\":84033543,"
            "\"task_id\":\"9\",\"subtask_name\":\"" + name + "\"}}");
    };
    CHECK(refused("benchy").empty()); // a teammate's
    CHECK(refused("").empty());
    const std::string again = refused("PB-1");
    CHECK(again.find("\"PB-1\"") != std::string::npos);
    CHECK(again.find("err_code") == std::string::npos);
    CHECK(refused("PB-1").empty()); // once

    send("stage3-rescue-key-02", "PB-2");
    obn::queue::test_mark_dispatched(kDevR, "stage3-rescue-key-02");
    const auto late = std::chrono::steady_clock::now() + std::chrono::minutes(6);
    CHECK(!obn::queue::claim_rescue(kDevR, "PB-2", late));

    frame("RUNNING");
    CHECK(!obn::queue::ready_for_print(kDevR));

    frame("FINISH"); // releases PB-2's lane
    send("stage3-rescue-key-03", "PB-3");
    obn::queue::test_mark_dispatched(kDevR, "stage3-rescue-key-03");
    frame("RUNNING");
    CHECK(refused("PB-3").empty()); // someone else's print is running
    frame("PREPARE");
    CHECK(refused("PB-3").empty()); // or being prepared
    frame("SOMETHING_NEW");
    CHECK(refused("PB-3").empty()); // unknown state: no resend
    frame("FINISH");
    const std::string rescued = refused("PB-3"); // claim kept, idle again
    CHECK(rescued.find("\"PB-3\"") != std::string::npos);
    CHECK(refused("PB-3").empty()); // once

    // Our refused cloud copy, the only send, whose resend was held back
    // never starts: the next IDLE frees the printer, and that print is
    // never sent again (#407).
    auto submit = [&](const std::string& key, const char* tag) {
        return call(client_op(
            "command.submit",
            ",\"params\":{\"submission_scope\":\"" + scope +
                "\",\"idempotency_key\":\"" + key + "\",\"command\":" +
                print_cmd(kDevR, "C:/none.gcode", std::string(64, '0'), tag) + "}"));
    };
    auto dispatched = [&](const std::string& key, const char* tag) {
        send(key, tag);
        obn::queue::test_mark_dispatched(kDevR, key);
        obn::queue::note_cloud_task(kDevR, "9"); // /my/task's id, as refused() reports it
    };
    int  tries = 0;
    auto held  = [&]() { // the next start to this printer is refused
        return err_code(submit("stage3-rescue-held-" + std::to_string(++tries), "PB-H")) ==
               "busy";
    };
    frame("FINISH"); // releases PB-3's lane
    dispatched("stage3-rescue-key-04", "PB-4");
    obn::queue::note_disconnected(kDevR); // not known to be idle
    CHECK(refused("PB-4").empty());
    frame("IDLE");
    CHECK(refused("PB-4").empty()); // never sent again
    send("stage3-rescue-key-05", "PB-5"); // printer free again

    // A resend that went out keeps the lane through the pre-start IDLE,
    // even if a later refusal is held back while it is under way.
    obn::queue::test_mark_dispatched(kDevR, "stage3-rescue-key-05");
    obn::queue::note_cloud_task(kDevR, "9");
    CHECK(!refused("PB-5").empty());
    obn::queue::note_disconnected(kDevR);
    CHECK(refused("PB-5").empty());
    frame("IDLE");
    CHECK(held());

    // Held back after the claim, right before the send: same release.
    frame("FINISH");
    dispatched("stage3-rescue-key-07", "PB-7");
    CHECK(obn::queue::claim_rescue(kDevR, "PB-7"));
    obn::queue::rescue_skipped(kDevR, "9", /*claimed=*/true);
    frame("IDLE");
    CHECK(!obn::queue::claim_rescue(kDevR, "PB-7"));
    send("stage3-rescue-key-08", "PB-8");

    // A LAN copy that may have reached the printer can still start from
    // its pre-start IDLE: the refused cloud copy keeps the lane held.
    obn::queue::test_mark_dispatched(kDevR, "stage3-rescue-key-08");
    obn::queue::note_lan_print_sent(kDevR);
    obn::queue::note_cloud_task(kDevR, "9");
    obn::queue::note_disconnected(kDevR);
    CHECK(refused("PB-8").empty());
    frame("IDLE");
    CHECK(held());

    // A lab mate's refused print with our name is not ours: lane held.
    frame("FINISH");
    dispatched("stage3-rescue-key-09", "PB-9");
    obn::queue::note_disconnected(kDevR);
    CHECK(obn::Agent::refused_print_to_resend(kDevR,
        "{\"print\":{\"command\":\"project_file\",\"err_code\":84033543,"
        "\"task_id\":\"77\",\"subtask_name\":\"PB-9\"}}").empty());
    frame("IDLE");
    CHECK(held());

    // Too late to be the refusal of our send: lane held.
    frame("FINISH");
    dispatched("stage3-rescue-key-10", "PB-10");
    obn::queue::rescue_skipped(kDevR, "9", /*claimed=*/false,
                               std::chrono::steady_clock::now() + std::chrono::minutes(6));
    frame("IDLE");
    CHECK(held());

    obn::queue::test_clear_command_session();
    obn::queue::test_set_dispatch_enabled(true);
    fs::remove_all(cdir, ec);
}

#ifndef _WIN32
// ---------------------------------------------------------------------------
// The real print worker against a local HTTP server that plays the cloud: the
// task may only be created while the printer is known to be free.
// ---------------------------------------------------------------------------
namespace {

struct FakeCloud {
    int                      listen_fd = -1;
    int                      port      = 0;
    std::thread              thread;
    std::function<void()>    during_upload; // main file PUT, half received
    std::function<void()>    during_patch;  // the last call before /my/task
    std::vector<std::string> calls;         // read after stop()

    FakeCloud()
    {
        listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len        = sizeof(addr);
        CHECK(::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), len) == 0);
        CHECK(::listen(listen_fd, 8) == 0);
        ::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ntohs(addr.sin_port);
    }

    std::string url() const { return "http://127.0.0.1:" + std::to_string(port); }

    void start()
    {
        thread = std::thread([this] {
            for (;;) {
                const int fd = ::accept(listen_fd, nullptr, nullptr);
                if (fd < 0) return;
                const bool more = serve(fd);
                ::close(fd);
                if (!more) return;
            }
        });
    }

    void stop()
    {
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port        = htons(static_cast<std::uint16_t>(port));
        CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        const char quit[] = "QUIT / HTTP/1.1\r\n\r\n";
        CHECK(::send(fd, quit, sizeof(quit) - 1, 0) > 0);
        thread.join();
        ::close(fd);
        ::close(listen_fd);
    }

    bool serve(int fd)
    {
        std::string in;
        char        buf[16384];
        std::size_t head = std::string::npos;
        while ((head = in.find("\r\n\r\n")) == std::string::npos) {
            const auto n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) return true;
            in.append(buf, static_cast<std::size_t>(n));
        }
        const std::string call = in.substr(0, in.find(' ', in.find(' ') + 1));
        if (call == "QUIT /") return false;
        calls.push_back(call);

        std::size_t body = 0;
        const auto  cl   = in.find("Content-Length: ");
        if (cl < head) body = std::stoul(in.substr(cl + 16));
        std::size_t got    = in.size() - head - 4;
        bool        hooked = call != "PUT /s3/main" || !during_upload;
        while (got < body) {
            if (!hooked && got >= body / 2) {
                hooked = true;
                during_upload();
            }
            const auto n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) return true; // the upload was stopped
            got += static_cast<std::size_t>(n);
        }
        if (call.rfind("PATCH ", 0) == 0 && during_patch) during_patch();

        std::string out = "{}";
        if (call == "POST /v1/iot-service/api/user/project")
            out = "{\"project_id\":\"p1\",\"model_id\":\"m1\",\"profile_id\":\"f1\","
                  "\"upload_ticket\":\"t1\",\"upload_url\":\"" + url() + "/s3/config\"}";
        else if (call.rfind("GET /v1/iot-service/api/user/notification", 0) == 0)
            out = "{\"message\":\"success\"}";
        else if (call.rfind("GET /v1/iot-service/api/user/upload", 0) == 0)
            out = "{\"urls\":[{\"url\":\"" + url() + "/s3/main\"}]}";
        else if (call == "POST /v1/user-service/my/task")
            out = "{\"id\":\"77\"}";
        const std::string resp =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
            "Content-Length: " + std::to_string(out.size()) + "\r\n\r\n" + out;
        ::send(fd, resp.data(), resp.size(), 0);
        return true;
    }

    int count(const std::string& call) const
    {
        return static_cast<int>(std::count(calls.begin(), calls.end(), call));
    }
};

} // namespace

static void test_recheck_before_task()
{
    namespace fs = std::filesystem;
    const std::string kDevT = "01P00C490800272";
    const std::string kTask = "POST /v1/user-service/my/task";
    // 4 MB, so the upload is still going when the server is half way.
    const std::string gcode(4 * 1024 * 1024, 'G');
    unsigned char     md[32];
    unsigned          mdn = 0;
    EVP_Digest(gcode.data(), gcode.size(), md, &mdn, EVP_sha256(), nullptr);
    std::string sha;
    for (unsigned i = 0; i < mdn; ++i) {
        char hex[3];
        std::snprintf(hex, sizeof(hex), "%02x", md[i]);
        sha += hex;
    }

    auto push = [&](obn::Agent& a, const std::string& fields) {
        a.test_cloud_message_callback()(
            kDevT, "{\"print\":{\"command\":\"push_status\",\"msg\":1," + fields + "}}");
    };
    auto finish  = [&](obn::Agent& a) { push(a, "\"gcode_state\":\"FINISH\""); };
    auto running = [&](obn::Agent& a) { push(a, "\"gcode_state\":\"RUNNING\""); };
    auto drop    = [](obn::Agent& a) { a.test_cloud_connected_callback()(1, 7, "lost"); };
    auto back    = [](obn::Agent& a) { a.test_cloud_connected_callback()(0, 0, "ok"); };

    using Hook = std::function<void(obn::Agent&)>;
    struct Case {
        const char* name;
        Hook        upload, patch;
        bool        starts;
    };
    const Case cases[] = {
        {"free all the way", finish, finish, true},
        {"taken mid-upload", running, nullptr, false},
        {"taken after the upload", nullptr, running, false},
        // The last state seen is FINISH in all of these.
        {"dropped mid-upload", drop, nullptr, false},
        {"dropped after the upload", nullptr, drop, false},
        {"back, but only a diff so far", nullptr,
         [&](obn::Agent& a) { drop(a); back(a); push(a, "\"wifi_signal\":\"-50dBm\""); }, false},
        {"back and reported free", nullptr,
         [&](obn::Agent& a) { drop(a); back(a); finish(a); }, true},
    };

    int n = 0;
    for (const Case& c : cases) {
        const int      before = fail_count;
        const fs::path dir = fs::temp_directory_path() / "obn_queue_recheck_test";
        std::error_code ec;
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        const std::string file = (dir / "plate.gcode.3mf").string();
        std::ofstream(file, std::ios::binary) << gcode;

        FakeCloud cloud;
        std::ofstream(dir / "obn.conf") << "cloud_global_api_host = " << cloud.url()
                                        << "\ncloud_print = cloud_only\nblock_cloud = 0\n";
        {
            obn::Agent a(dir.string());
            a.set_config_dir(dir.string());
            CHECK(obn::config::current().cloud_global_api_host == cloud.url());
            CHECK(a.apply_login_info("{\"data\":{\"token\":\"fake\",\"user\":"
                                     "{\"uid\":\"u_recheck\",\"name\":\"t\"}}}") == 0);
            if (c.upload) cloud.during_upload = [&] { c.upload(a); };
            if (c.patch)  cloud.during_patch  = [&] { c.patch(a); };
            cloud.start();
            finish(a);

            const std::string key = "recheck-before-task-" + std::to_string(++n);
            Envelope e = call(req("capabilities", "", "q7"));
            const std::string scope = e.v.find("result.submission.scope").as_string();
            e = call(client_op("command.submit",
                ",\"params\":{\"submission_scope\":\"" + scope +
                    "\",\"idempotency_key\":\"" + key + "\",\"command\":" +
                    print_cmd(kDevT, file, sha, "PB-7") + "}"));
            CHECK(ok(e));
            std::string state;
            for (int i = 0; i < 200; ++i) {
                e = call(client_op("command.get",
                    ",\"params\":{\"submission_scope\":\"" + scope +
                        "\",\"idempotency_key\":\"" + key + "\"}"));
                state = e.v.find("result.state").as_string();
                if (state != "accepted" && state != "working") break;
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            cloud.stop();
            CHECK(cloud.count("PUT /s3/main") == 1); // it got as far as the upload
            CHECK(cloud.count(kTask) == (c.starts ? 1 : 0));
            CHECK(state == (c.starts ? "succeeded" : "unknown"));
            CHECK(e.v.find("result.dispatch").as_string() ==
                  (c.starts ? "confirmed" : "may_have_been_sent"));
            finish(a); // frees the print lane for the next case
        }
        fs::remove_all(dir, ec);
        if (fail_count != before) std::fprintf(stderr, "  in case: %s\n", c.name);
    }
}
#endif

int main()
{
    test_validation();
    test_capabilities();
    test_client_lifecycle();
    test_devices_watch_snapshot();
    test_events_poll();
    test_session_purge();
    test_read_text_file();
    test_mapping_outputs();
    test_commands();
    test_job_correlation();
    test_rescue_claim();
#ifndef _WIN32
    test_recheck_before_task();
#endif

    if (fail_count) {
        std::fprintf(stderr, "%d check(s) failed\n", fail_count);
        return 1;
    }
    std::printf("queue_api_test: all checks passed\n");
    return 0;
}
