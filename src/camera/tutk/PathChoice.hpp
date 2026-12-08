#pragma once

// Direct-then-relay path choice for one camera request.
//
// The first open prefers the printer's direct (punched) path; the
// rendezvous may still land on the relay when the printer does not answer
// the punch in time. When an attempt fails on one path (no session, DTLS
// failure, the printer closed it, or no video in time), the next attempt
// asks for the other one, so a request never gives up while a path is
// untried. A LAN session counts as direct.

namespace obn {
namespace camera {
namespace tutk {

enum class TutkPath { Lan, Direct, Relay };

inline const char* tutk_path_name(TutkPath p)
{
    switch (p) {
    case TutkPath::Lan:    return "lan";
    case TutkPath::Direct: return "p2p";
    case TutkPath::Relay:  return "relay";
    }
    return "?";
}

class PathChooser {
public:
    // True when the next open should skip the punch and take the relay.
    bool want_relay() const { return want_relay_; }

    // An attempt that used `used` failed before giving a frame. Switches the
    // preference to the other path and returns the reason for the log.
    const char* on_failure(TutkPath used)
    {
        if (used == TutkPath::Relay) {
            want_relay_ = false;
            return "the relay failed, trying the direct path";
        }
        want_relay_ = true;
        return "the direct path failed, trying the relay";
    }

    // The open itself failed: count it against the path that was asked for.
    const char* on_open_failure()
    {
        return on_failure(want_relay_ ? TutkPath::Relay : TutkPath::Direct);
    }

private:
    bool want_relay_ = false;
};

} // namespace tutk
} // namespace camera
} // namespace obn
