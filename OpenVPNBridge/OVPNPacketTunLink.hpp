// Plain C++ interface between the bridge (.mm) and the packet tun in OVPNCore.cpp. The core's
// internal headers only compile inside the ovpncli.cpp translation unit, so nothing here uses them.

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace openvpn {
struct TunClientFactory;
namespace ExternalTun {
struct Config;
}
} // namespace openvpn

namespace fvpn {

struct Route
{
    std::string address;
    int prefix_length = 0;
};

struct NetworkSettings
{
    std::string remote_address;
    std::string ipv4_address;
    int ipv4_prefix_length = -1;
    std::string ipv6_address;
    int ipv6_prefix_length = -1;
    bool redirect_ipv4 = false;
    bool redirect_ipv6 = false;
    bool block_ipv6 = false;
    std::vector<Route> included_ipv4, excluded_ipv4, included_ipv6, excluded_ipv6;
    std::vector<std::string> dns_servers, dns_match_domains, search_domains;
    int mtu = 0;
};

// Implemented by the bridge; called on the core's io thread.
struct PacketTunHost
{
    virtual ~PacketTunHost() = default;
    // Blocks until the system applied the settings: the core requires the tun to be connected
    // when tun_start returns. Returns an error text, empty on success.
    virtual std::string apply_settings(const NetworkSettings &settings) = 0;
    virtual void write_packet(const unsigned char *data, std::size_t size) = 0;
};

class PacketTunLink;

std::shared_ptr<PacketTunLink> make_packet_tun_link(PacketTunHost &host);
openvpn::TunClientFactory *new_packet_tun_factory(const openvpn::ExternalTun::Config &conf,
                                                  const std::shared_ptr<PacketTunLink> &link);

// Thread-safe; each call is posted to the io thread of the current tun, or dropped if there is none.
void packet_tun_receive(const std::shared_ptr<PacketTunLink> &link,
                        std::vector<std::vector<unsigned char>> packets);
// After connect() returned the io_context is gone; nothing may be posted to it any more.
void packet_tun_reset(const std::shared_ptr<PacketTunLink> &link);

} // namespace fvpn
