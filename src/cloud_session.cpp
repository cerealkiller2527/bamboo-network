#include "obn/cloud_session.hpp"

#include "obn/bambu_networking.hpp"
#include "obn/config.hpp"
#include "obn/lan_tls.hpp"
#include "obn/log.hpp"
#include "obn/mqtt_client.hpp"

#include <mosquitto.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <random>
#include <sstream>
#include <thread>
#include <utility>

namespace obn {

namespace {

std::string make_client_id(const std::string& user_id)
{
    // Bambu's real plugin uses a client id shaped roughly like
    //   "u_<USER_ID>_<hex>". We mirror the prefix so the broker-side
    // logs show which user the connection belongs to; the broker does
    // NOT enforce the format, so any unique string works.
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    std::ostringstream os;
    os << "u_" << user_id << "_" << std::hex << rng();
    return os.str();
}

// Map a libmosquitto CONNACK rc back onto Studio's OnServerConnectedFn
// contract:
//   return_code >= 0   success
//   return_code < 0    generic failure
//   return_code == 5   Studio sees this as "login expired" and forces
//                      a logout + re-login. MQTT CONNACK 5 (bad user/
//                      password) maps 1:1 to that.
int map_connack_to_status(int rc, int& reason)
{
    reason = rc;
    if (rc == 0) return 0;          // BBL::ConnectStatusOk
    if (rc == 5) return 5;          // signal auth failure explicitly
    // Anything else: negative to trigger generic "server failed" UI.
    return -1;
}

} // namespace

CloudSession::CloudSession()  = default;
CloudSession::~CloudSession() { stop(); }

void CloudSession::configure(std::string region,
                             std::string user_id,
                             std::string access_token,
                             std::string ca_file)
{
    std::lock_guard<std::mutex> lk(mu_);
    region_       = std::move(region);
    user_id_      = std::move(user_id);
    access_token_ = std::move(access_token);
    ca_file_      = std::move(ca_file);
}

std::string CloudSession::mqtt_host_() const
{
    return obn::config::cloud_mqtt_host_for(obn::config::current(), region_);
}

std::string CloudSession::report_topic_(const std::string& dev_id) const
{
    return "device/" + dev_id + "/report";
}

std::string CloudSession::request_topic_(const std::string& dev_id) const
{
    return "device/" + dev_id + "/request";
}

int CloudSession::start(ConnectedCb on_connected,
                        MessageCb   on_message,
                        SubscribeFailedCb on_subscribe_failed)
{
    if (started_.exchange(true, std::memory_order_acq_rel)) {
        // Already running - Studio sometimes calls connect_server()
        // more than once. Re-use the existing client.
        return BAMBU_NETWORK_SUCCESS;
    }
    // New session epoch: a worker still finishing an earlier session now
    // knows it is stale (see start_epoch_ in the header).
    ++start_epoch_;

    std::string user_id;
    std::string token;
    std::string ca_file;
    std::string host;
    {
        std::lock_guard<std::mutex> lk(mu_);
        on_connected_       = std::move(on_connected);
        on_message_         = std::move(on_message);
        on_subscribe_failed_= std::move(on_subscribe_failed);
        user_id             = user_id_;
        token               = access_token_;
        ca_file             = ca_file_;
        host                = mqtt_host_();
    }

    if (user_id.empty() || token.empty()) {
        OBN_WARN("cloud mqtt: start without configured credentials");
        started_.store(false, std::memory_order_release);
        return BAMBU_NETWORK_ERR_INVALID_HANDLE;
    }

    std::shared_ptr<mqtt::Client> client;
    try {
        client = std::make_shared<mqtt::Client>(make_client_id(user_id));
    } catch (const std::exception& e) {
        OBN_ERROR("cloud mqtt::Client ctor failed: %s", e.what());
        started_.store(false, std::memory_order_release);
        return BAMBU_NETWORK_ERR_CONNECT_FAILED;
    }

    client->set_on_connect([this](int rc) {
        int reason = 0;
        int status = map_connack_to_status(rc, reason);
        if (rc == 0) {
            connected_.store(true, std::memory_order_release);
            OBN_INFO("cloud mqtt: connected, re-applying %zu subscriptions",
                     [this]{ std::lock_guard<std::mutex> lk(mu_); return subscribed_.size(); }());
            {
                std::lock_guard<std::mutex> lk(mu_);
                active_.clear();
                apply_subscriptions_locked_();
            }
        } else {
            connected_.store(false, std::memory_order_release);
            OBN_WARN("cloud mqtt CONNACK rc=%d (%s)", rc, mqtt::Client::err_str(rc));
        }
        ConnectedCb cb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            cb = on_connected_;
        }
        if (cb) {
            cb(status, reason,
               rc == 0 ? std::string{"ok"}
                       : std::string{"mqtt CONNACK rc="} + mqtt::Client::err_str(rc));
        }
    });

    client->set_on_disconnect([this](int rc) {
        connected_.store(false, std::memory_order_release);
        OBN_WARN("cloud mqtt disconnect rc=%d (%s)", rc, mqtt::Client::err_str(rc));
        ConnectedCb cb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            cb = on_connected_;
            active_.clear();
        }
        if (cb) {
            // status=-1 so Studio treats it as a transport failure and
            // shows the "cloud disconnected" notification; mosquitto
            // itself will try to reconnect because we used loop_start.
            cb(-1, rc,
               std::string{"cloud mqtt disconnect rc="} + mqtt::Client::err_str(rc));
        }
    });

    client->set_on_message([this](const mqtt::Message& msg) {
        // Topic is device/<dev_id>/report. Pull the dev_id out; any
        // other topic shape we ignore (shouldn't happen - we only ever
        // subscribe to report topics).
        const std::string kPrefix = "device/";
        const std::string kSuffix = "/report";
        std::string dev_id;
        if (msg.topic.size() > kPrefix.size() + kSuffix.size()
            && msg.topic.compare(0, kPrefix.size(), kPrefix) == 0
            && msg.topic.compare(msg.topic.size() - kSuffix.size(), kSuffix.size(), kSuffix) == 0) {
            dev_id = msg.topic.substr(kPrefix.size(),
                                      msg.topic.size() - kPrefix.size() - kSuffix.size());
        } else {
            OBN_DEBUG("cloud mqtt: ignoring topic %s", msg.topic.c_str());
            return;
        }
        MessageCb cb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            cb = on_message_;
        }
        if (cb) cb(std::move(dev_id), msg.payload);
    });

    mqtt::ConnectConfig cfg;
    cfg.host         = host;
    cfg.port         = obn::config::current().cloud_mqtt_port;
    cfg.username     = "u_" + user_id;
    cfg.password     = token;
    cfg.use_tls      = true;
    // Cloud broker runs a real, publicly-trusted (DigiCert) cert, so we
    // verify both the chain and the hostname. On Windows, ca_file (below)
    // is Agent::connect_cloud's vendored standard CA bundle
    // (obn::tls::kCloudCaBundlePem) rather than a Bambu-specific one, so
    // it actually chains.
    //
    // lan_tls_skip_verify / OBN_SKIP_TLS_VERIFY turns both checks off here
    // too: it is the escape hatch for a TLS-inspecting proxy whose root is
    // not in the vendored bundle, or for a bundle that has gone stale.
    const bool verify         = obn::lan_tls::verify_enabled();
    cfg.tls_insecure          = !verify;
    cfg.tls_skip_chain_verify = !verify;
    cfg.ca_file               = ca_file; // optional override; empty -> system store
    cfg.keepalive_s           = 60;

    OBN_INFO("cloud mqtt: connecting to %s:%d as u_%s (token=%zu bytes, "
             "tls_verify=%d)",
             cfg.host.c_str(), cfg.port, user_id.c_str(), token.size(),
             verify ? 1 : 0);

    // mosquitto_connect_async resolves the broker hostname synchronously in
    // the calling thread (getaddrinfo): on a slow link that blocks for
    // seconds, and Studio calls connect_server() from the UI thread at
    // startup (issue #35). Hand the whole connect to a worker and return
    // now; connection progress still arrives through the ConnectedCb.
    // started_ was latched above, so a repeated connect_server() or the
    // 1 Hz refresh tick cannot stack a second worker for this session.
    const std::uint64_t epoch = start_epoch_.load(std::memory_order_relaxed);
    try {
        auto self = shared_from_this();
        std::thread([self, client, cfg, epoch] {
            // Counts this worker in connect_workers_ for stop()'s wait;
            // runs on every exit path, including the early bail below.
            struct Guard {
                CloudSession* s;
                ~Guard() {
                    std::lock_guard<std::mutex> lk(s->mu_);
                    if (--s->connect_workers_ == 0) s->connect_cv_.notify_all();
                }
            } guard{self.get()};
            {
                std::lock_guard<std::mutex> lk(self->mu_);
                ++self->connect_workers_;
                // stop() already ran, or a later start() took the epoch
                // over: nothing published, nothing to tear down.
                if (!self->started_.load(std::memory_order_acquire) ||
                    self->start_epoch_.load(std::memory_order_acquire) != epoch)
                    return;
                // Published before connect(): the CONNACK callback subscribes
                // via client_.
                self->client_ = client;
            }
            const int rc = client->connect(cfg);
            bool stale;
            {
                std::lock_guard<std::mutex> lk(self->mu_);
                stale = !self->started_.load(std::memory_order_acquire) ||
                        self->start_epoch_.load(std::memory_order_acquire) != epoch;
                if (stale && self->client_ == client) self->client_.reset();
            }
            if (rc != MOSQ_ERR_SUCCESS) {
                OBN_ERROR("cloud mqtt connect_async rc=%d (%s)",
                          rc, mqtt::Client::err_str(rc));
                {
                    std::lock_guard<std::mutex> lk(self->mu_);
                    if (self->client_ == client) self->client_.reset();
                }
                // Only clear the latch if no newer start() owns it.
                if (self->start_epoch_.load(std::memory_order_acquire) == epoch)
                    self->started_.store(false, std::memory_order_release);
                return;
            }
            if (stale) {
                // stop() ran while we were connecting: tear down what we
                // just started so a dead session does not stay online.
                client->disconnect();
            }
        }).detach();
    } catch (const std::exception& e) {
        // std::system_error from thread creation, or bad_weak_ptr if the
        // session is not shared_ptr-managed. Either way no worker exists.
        OBN_WARN("cloud mqtt: connect worker spawn failed (%s); session idle",
                 e.what());
        started_.store(false, std::memory_order_release);
        return BAMBU_NETWORK_ERR_CONNECT_FAILED;
    }
    return BAMBU_NETWORK_SUCCESS;
}

void CloudSession::stop()
{
    if (!started_.exchange(false, std::memory_order_acq_rel)) return;
    std::shared_ptr<mqtt::Client> client;
    {
        std::unique_lock<std::mutex> lk(mu_);
        // A connect worker may still be inside mosquitto_connect_async
        // (blocking DNS). Wait for it: it either leaves a client behind for
        // the disconnect below or tears its own connection down, and a
        // callback armed on a running loop must not fire after we return
        // (the handlers hold raw pointers into the caller's world).
        connect_cv_.wait(lk, [this] { return connect_workers_ == 0; });
        client = std::move(client_);
    }
    // Joins the loop thread, so mu_ must not be held: its callbacks take it.
    // A publisher still holding a snapshot keeps the object alive; its final
    // release is then a plain mosquitto_destroy.
    if (client) client->disconnect();
    connected_.store(false, std::memory_order_release);
    std::lock_guard<std::mutex> lk(mu_);
    active_.clear();
}

int CloudSession::add_subscribe(const std::vector<std::string>& dev_ids)
{
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& d : dev_ids) {
        if (d.empty()) continue;
        subscribed_.insert(d);
    }
    if (connected_.load(std::memory_order_acquire)) {
        apply_subscriptions_locked_();
    }
    return BAMBU_NETWORK_SUCCESS;
}

int CloudSession::del_subscribe(const std::vector<std::string>& dev_ids)
{
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& d : dev_ids) {
        subscribed_.erase(d);
        if (active_.erase(d) && client_) {
            client_->unsubscribe(report_topic_(d));
        }
    }
    return BAMBU_NETWORK_SUCCESS;
}

void CloudSession::apply_subscriptions_locked_()
{
    if (!client_) return;
    // Collect everything we need to act on into local vectors so we
    // can release the lock before calling user callbacks.
    std::vector<std::string> to_sub;
    for (const auto& d : subscribed_) {
        if (!active_.count(d)) to_sub.push_back(d);
    }
    std::vector<std::string> failed;
    for (const auto& d : to_sub) {
        int rc = client_->subscribe(report_topic_(d), /*qos=*/0);
        if (rc != MOSQ_ERR_SUCCESS) {
            OBN_WARN("cloud mqtt: subscribe %s failed rc=%d (%s)",
                     d.c_str(), rc, mqtt::Client::err_str(rc));
            failed.push_back(d);
            continue;
        }
        active_.insert(d);
        OBN_INFO("cloud mqtt: subscribed to %s", report_topic_(d).c_str());
    }
    if (!failed.empty()) {
        SubscribeFailedCb cb = on_subscribe_failed_;
        mu_.unlock();
        if (cb) for (const auto& d : failed) cb(d);
        mu_.lock();
    }
}

std::vector<std::string> CloudSession::active_devices() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return {active_.begin(), active_.end()};
}

int CloudSession::publish(const std::string& dev_id,
                          const std::string& json_str,
                          int qos)
{
    std::shared_ptr<mqtt::Client> client;
    {
        std::lock_guard<std::mutex> lk(mu_);
        client = client_;
    }
    if (!client || !connected_.load(std::memory_order_acquire)) {
        OBN_WARN("cloud mqtt: publish to %s while disconnected", dev_id.c_str());
        return BAMBU_NETWORK_ERR_SEND_MSG_FAILED;
    }
    // Printer commands always go out at QoS 0. libmosquitto keeps an
    // unacknowledged QoS 1 publish in its outgoing in-flight queue across
    // reconnects and re-sends it after the next CONNACK, even with
    // clean_session=true (message__reconnect_reset + message__retry_check).
    // A stop sent hours earlier was replayed that way when the LAN link
    // dropped ("Malformed packet") and came back, cancelling a print at 81%.
    // A command the printer did not get is visible in its next report; a
    // stale command delivered late is not recoverable (issue persano#9).
    (void)qos;
    int rc = client->publish(request_topic_(dev_id), json_str, /*qos=*/0, /*retain=*/false);
    if (rc != MOSQ_ERR_SUCCESS) {
        OBN_WARN("cloud mqtt: publish to %s rc=%d (%s)",
                 dev_id.c_str(), rc, mqtt::Client::err_str(rc));
        return BAMBU_NETWORK_ERR_SEND_MSG_FAILED;
    }
    return BAMBU_NETWORK_SUCCESS;
}

} // namespace obn
