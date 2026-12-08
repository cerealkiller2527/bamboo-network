// Hermetic test for the direct-then-relay path choice (PathChoice.hpp).
#include "PathChoice.hpp"

#include <cstdio>
#include <cstring>

using obn::camera::tutk::PathChooser;
using obn::camera::tutk::TutkPath;

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #c); ++failures; } } while (0)

int main()
{
    {   // starts on the direct path
        PathChooser pc;
        CHECK(!pc.want_relay());
    }
    {   // direct fails -> relay next; relay fails -> direct again
        PathChooser pc;
        CHECK(std::strstr(pc.on_failure(TutkPath::Direct), "relay") != nullptr);
        CHECK(pc.want_relay());
        pc.on_failure(TutkPath::Relay);
        CHECK(!pc.want_relay());
    }
    {   // a LAN session counts as direct
        PathChooser pc;
        pc.on_failure(TutkPath::Lan);
        CHECK(pc.want_relay());
    }
    {   // wanted direct, rendezvous fell back to the relay, relay failed:
        // the next try is direct, not the relay again
        PathChooser pc;
        pc.on_failure(TutkPath::Relay);
        CHECK(!pc.want_relay());
    }
    {   // open failures alternate on the asked-for path, so two in a row try both
        PathChooser pc;
        pc.on_open_failure();
        CHECK(pc.want_relay());
        pc.on_open_failure();
        CHECK(!pc.want_relay());
    }
    {   // no path is left untried within two failed attempts, whatever happens
        for (int a = 0; a < 3; ++a) {
            PathChooser pc;
            const TutkPath first = a == 0 ? TutkPath::Direct : a == 1 ? TutkPath::Lan : TutkPath::Relay;
            const bool asked_relay_first = pc.want_relay();
            pc.on_failure(first);
            const bool used_relay_first = first == TutkPath::Relay;
            CHECK(!asked_relay_first);
            CHECK(pc.want_relay() != used_relay_first);
        }
    }
    if (failures == 0) std::printf("tutk_path_test: all passed\n");
    return failures == 0 ? 0 : 1;
}
