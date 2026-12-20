// TunClient that exchanges packets with NEPacketTunnelFlow instead of a utun device (SPEC 3.4).
// Only built with OPENVPN_EXTERNAL_TUN_FACTORY, and only included from OVPNCore.cpp after
// ovpncli.cpp. The tun lives on the core's io thread; other threads reach it through PacketTunLink.

#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "OVPNPacketTunLink.hpp"

#include <openvpn/tun/builder/capture.hpp>
#include <openvpn/tun/client/tunbase.hpp>
#include <openvpn/tun/client/tunprop.hpp>
#include <openvpn/tun/extern/config.hpp>

namespace fvpn {

using namespace openvpn;

class PacketTunClient;

class PacketTunLink : public std::enable_shared_from_this<PacketTunLink>
{
  public:
    explicit PacketTunLink(PacketTunHost &host)
        : host(host)
    {
    }

    void attach(openvpn_io::io_context &io, PacketTunClient *tun)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        io_ = &io;
        tun_ = tun;
    }

    void detach(PacketTunClient *tun)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (tun_ == tun)
            tun_ = nullptr;
    }

    void reset()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        tun_ = nullptr;
        io_ = nullptr;
    }

    // Runs fn on the io thread with whichever tun is current then.
    void post(std::function<void(PacketTunClient &)> fn)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!io_)
            return;
        openvpn_io::post(*io_, [self = shared_from_this(), fn = std::move(fn)]() {
            PacketTunClient *tun = nullptr;
            {
                std::lock_guard<std::mutex> lock(self->mutex_);
                tun = self->tun_;
            }
            // detach() also runs on this thread, so the pointer stays valid during fn.
            if (tun)
                fn(*tun);
        });
    }

    PacketTunHost &host;

  private:
    std::mutex mutex_;
    openvpn_io::io_context *io_ = nullptr;
    PacketTunClient *tun_ = nullptr;
};

inline NetworkSettings MakeNetworkSettings(const TunBuilderCapture &c)
{
    NetworkSettings s;
    s.remote_address = c.remote_address.address;
    if (c.tunnel_address_index_ipv4 >= 0)
    {
        const auto &a = c.tunnel_addresses.at(static_cast<size_t>(c.tunnel_address_index_ipv4));
        s.ipv4_address = a.address;
        s.ipv4_prefix_length = a.prefix_length;
    }
    if (c.tunnel_address_index_ipv6 >= 0)
    {
        const auto &a = c.tunnel_addresses.at(static_cast<size_t>(c.tunnel_address_index_ipv6));
        s.ipv6_address = a.address;
        s.ipv6_prefix_length = a.prefix_length;
    }
    s.redirect_ipv4 = c.reroute_gw.ipv4;
    s.redirect_ipv6 = c.reroute_gw.ipv6;
    s.block_ipv6 = c.block_ipv6;
    for (const auto &r : c.add_routes)
        (r.ipv6 ? s.included_ipv6 : s.included_ipv4).push_back({r.address, r.prefix_length});
    for (const auto &r : c.exclude_routes)
        (r.ipv6 ? s.excluded_ipv6 : s.excluded_ipv4).push_back({r.address, r.prefix_length});
    // std::map is ordered by priority; the lowest value is the preferred server.
    if (!c.dns_options.servers.empty())
    {
        const auto &server = c.dns_options.servers.begin()->second;
        for (const auto &a : server.addresses)
            if (a.port == 0 || a.port == 53) // NEDNSSettings has no port
                s.dns_servers.push_back(a.address);
        for (const auto &d : server.domains)
            s.dns_match_domains.push_back(d.domain);
    }
    for (const auto &d : c.dns_options.search_domains)
        s.search_domains.push_back(d.domain);
    s.mtu = c.mtu;
    return s;
}

class PacketTunConfig : public TunClientFactory
{
  public:
    using Ptr = RCPtr<PacketTunConfig>;

    PacketTunConfig(const ExternalTun::Config &conf, std::shared_ptr<PacketTunLink> link)
        : tun_prop(conf.tun_prop), frame(conf.frame), stats(conf.stats), link(std::move(link))
    {
    }

    TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &io_context,
                                      TunClientParent &parent,
                                      TransportClient *transcli) override;

    bool supports_epoch_data() override
    {
        return true;
    }

    TunProp::Config tun_prop;
    Frame::Ptr frame;
    SessionStats::Ptr stats;
    std::shared_ptr<PacketTunLink> link;
};

class PacketTunClient : public TunClient
{
  public:
    using Ptr = RCPtr<PacketTunClient>;

    PacketTunClient(openvpn_io::io_context &io, PacketTunConfig *config, TunClientParent &parent)
        : io_(io), config_(config), parent_(parent), state_(new TunProp::State())
    {
        config_->link->attach(io_, this);
    }

    ~PacketTunClient() override
    {
        stop();
    }

    void tun_start(const OptionList &opt, TransportClient &transcli, CryptoDCSettings &) override
    {
        if (halt_ || started_)
            return;
        started_ = true;
        try
        {
            TunBuilderCapture::Ptr capture(new TunBuilderCapture());
            parent_.tun_pre_tun_config();
            TunProp::configure_builder(capture.get(),
                                       state_.get(),
                                       config_->stats.get(),
                                       transcli.server_endpoint_addr(),
                                       config_->tun_prop,
                                       opt,
                                       nullptr,
                                       false);
            settings_applied(config_->link->host.apply_settings(MakeNetworkSettings(*capture)));
        }
        catch (const std::exception &e)
        {
            parent_.tun_error(Error::TUN_SETUP_FAILED, e.what());
        }
    }

    void settings_applied(const std::string &error)
    {
        if (halt_)
            return;
        if (!error.empty())
        {
            parent_.tun_error(Error::TUN_SETUP_FAILED, error);
            return;
        }
        ready_ = true;
        parent_.tun_connected();
    }

    // io thread, packets read from packetFlow
    void receive(const std::vector<std::vector<unsigned char>> &packets)
    {
        if (halt_ || !ready_)
            return;
        const Frame::Context &ctx = (*config_->frame)[Frame::READ_TUN];
        for (const auto &p : packets)
        {
            if (p.empty() || p.size() > ctx.payload())
                continue;
            BufferAllocated buf = ctx.copy_by_value(p.data(), p.size());
            config_->stats->inc_stat(SessionStats::TUN_BYTES_IN, p.size());
            config_->stats->inc_stat(SessionStats::TUN_PACKETS_IN, 1);
            parent_.tun_recv(buf);
            if (halt_)
                return;
        }
    }

    bool tun_send(BufferAllocated &buf) override
    {
        if (halt_ || !ready_ || buf.empty())
            return false;
        config_->stats->inc_stat(SessionStats::TUN_BYTES_OUT, buf.size());
        config_->stats->inc_stat(SessionStats::TUN_PACKETS_OUT, 1);
        config_->link->host.write_packet(buf.c_data(), buf.size());
        return true;
    }

    std::string tun_name() const override
    {
        return "NEPacketTunnelFlow";
    }

    std::string vpn_ip4() const override
    {
        return state_->vpn_ip4_addr.specified() ? state_->vpn_ip4_addr.to_string() : "";
    }

    std::string vpn_ip6() const override
    {
        return state_->vpn_ip6_addr.specified() ? state_->vpn_ip6_addr.to_string() : "";
    }

    std::string vpn_gw4() const override
    {
        return state_->vpn_ip4_gw.specified() ? state_->vpn_ip4_gw.to_string() : "";
    }

    std::string vpn_gw6() const override
    {
        return state_->vpn_ip6_gw.specified() ? state_->vpn_ip6_gw.to_string() : "";
    }

    int vpn_mtu() const override
    {
        return state_->mtu;
    }

    void set_disconnect() override
    {
    }

    void stop() override
    {
        if (!halt_)
        {
            halt_ = true;
            ready_ = false;
            config_->link->detach(this);
        }
    }


  private:
    openvpn_io::io_context &io_;
    PacketTunConfig::Ptr config_;
    TunClientParent &parent_;
    TunProp::State::Ptr state_;
    bool halt_ = false;
    bool started_ = false;
    bool ready_ = false;
};

inline TunClient::Ptr PacketTunConfig::new_tun_client_obj(openvpn_io::io_context &io_context,
                                                          TunClientParent &parent,
                                                          TransportClient *)
{
    return TunClient::Ptr(new PacketTunClient(io_context, this, parent));
}

std::shared_ptr<PacketTunLink> make_packet_tun_link(PacketTunHost &host)
{
    return std::make_shared<PacketTunLink>(host);
}

TunClientFactory *new_packet_tun_factory(const ExternalTun::Config &conf, const std::shared_ptr<PacketTunLink> &link)
{
    return new PacketTunConfig(conf, link);
}

void packet_tun_receive(const std::shared_ptr<PacketTunLink> &link, std::vector<std::vector<unsigned char>> packets)
{
    link->post([packets = std::move(packets)](PacketTunClient &t) { t.receive(packets); });
}

void packet_tun_reset(const std::shared_ptr<PacketTunLink> &link)
{
    link->reset();
}

} // namespace fvpn
