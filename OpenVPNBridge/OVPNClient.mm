// memset_s is only declared with this set before the first include of <string.h>.
#define __STDC_WANT_LIB_EXT1__ 1
#include <string.h>

#import "OVPNClient.h"

#include <exception>
#include <memory>
#include <string>

#include <client/ovpncli.hpp>

#include <mutex>
#include <sys/socket.h>
#include <vector>

#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
#include "OVPNPacketTunLink.hpp"
#endif

using namespace openvpn;

namespace {

NSString *ToNS(const std::string &s)
{
    return [[NSString alloc] initWithBytes:s.data() length:s.size() encoding:NSUTF8StringEncoding] ?: @"";
}

std::string ToStd(NSString *s)
{
    const char *utf8 = s.UTF8String;
    return utf8 ? std::string(utf8) : std::string();
}

// Overwrites the bytes before the string is freed; secrets must not linger in the heap.
void Wipe(std::string &s)
{
    volatile char *p = s.data();
    for (size_t i = 0; i < s.size(); ++i)
        p[i] = 0;
    s.clear();
}

// Wipes on every exit path, including exceptions from the core.
struct WipeOnExit
{
    std::string &value;
    ~WipeOnExit()
    {
        Wipe(value);
    }
};

std::string FromData(NSData *data)
{
    return data ? std::string(static_cast<const char *>(data.bytes), data.length) : std::string();
}

void WipeIfMutable(NSData *data)
{
    if ([data isKindOfClass:[NSMutableData class]])
    {
        NSMutableData *mutableData = (NSMutableData *)data;
        memset_s(mutableData.mutableBytes, mutableData.length, 0, mutableData.length);
    }
}

} // namespace

@interface OVPNRoute ()
- (instancetype)initWithAddress:(NSString *)address prefixLength:(NSInteger)prefixLength;
@end

@interface OVPNNetworkSettings ()
- (instancetype)initWithRemote:(NSString *)remote;
@property (nonatomic, readwrite, copy, nullable) NSString *ipv4Address;
@property (nonatomic, readwrite) NSInteger ipv4PrefixLength;
@property (nonatomic, readwrite, copy, nullable) NSString *ipv6Address;
@property (nonatomic, readwrite) NSInteger ipv6PrefixLength;
@property (nonatomic, readwrite) BOOL redirectIPv4;
@property (nonatomic, readwrite) BOOL redirectIPv6;
@property (nonatomic, readwrite) BOOL blockIPv6;
@property (nonatomic, readwrite, copy) NSArray<OVPNRoute *> *includedIPv4Routes;
@property (nonatomic, readwrite, copy) NSArray<OVPNRoute *> *excludedIPv4Routes;
@property (nonatomic, readwrite, copy) NSArray<OVPNRoute *> *includedIPv6Routes;
@property (nonatomic, readwrite, copy) NSArray<OVPNRoute *> *excludedIPv6Routes;
@property (nonatomic, readwrite, copy) NSArray<NSString *> *dnsServers;
@property (nonatomic, readwrite, copy) NSArray<NSString *> *dnsMatchDomains;
@property (nonatomic, readwrite, copy) NSArray<NSString *> *searchDomains;
@property (nonatomic, readwrite) NSInteger mtu;
@end

@interface OVPNConnectionInfo ()
- (instancetype)initWithInfo:(const ClientAPI::ConnectionInfo &)info stats:(const ClientAPI::TransportStats &)stats;
@end

namespace {

#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
NSArray<OVPNRoute *> *ToRoutes(const std::vector<fvpn::Route> &routes)
{
    NSMutableArray<OVPNRoute *> *out = [NSMutableArray arrayWithCapacity:routes.size()];
    for (const auto &r : routes)
        [out addObject:[[OVPNRoute alloc] initWithAddress:ToNS(r.address) prefixLength:r.prefix_length]];
    return out;
}

NSArray<NSString *> *ToStrings(const std::vector<std::string> &values)
{
    NSMutableArray<NSString *> *out = [NSMutableArray arrayWithCapacity:values.size()];
    for (const auto &v : values)
        [out addObject:ToNS(v)];
    return out;
}

OVPNNetworkSettings *MakeSettings(const fvpn::NetworkSettings &n)
{
    OVPNNetworkSettings *s = [[OVPNNetworkSettings alloc] initWithRemote:ToNS(n.remote_address)];
    if (!n.ipv4_address.empty())
    {
        s.ipv4Address = ToNS(n.ipv4_address);
        s.ipv4PrefixLength = n.ipv4_prefix_length;
    }
    if (!n.ipv6_address.empty())
    {
        s.ipv6Address = ToNS(n.ipv6_address);
        s.ipv6PrefixLength = n.ipv6_prefix_length;
    }
    s.redirectIPv4 = n.redirect_ipv4;
    s.redirectIPv6 = n.redirect_ipv6;
    s.blockIPv6 = n.block_ipv6;
    s.includedIPv4Routes = ToRoutes(n.included_ipv4);
    s.excludedIPv4Routes = ToRoutes(n.excluded_ipv4);
    s.includedIPv6Routes = ToRoutes(n.included_ipv6);
    s.excludedIPv6Routes = ToRoutes(n.excluded_ipv6);
    s.dnsServers = ToStrings(n.dns_servers);
    s.dnsMatchDomains = ToStrings(n.dns_match_domains);
    s.searchDomains = ToStrings(n.search_domains);
    s.mtu = n.mtu;
    return s;
}
#endif

class BridgeClient final : public ClientAPI::OpenVPNClient
#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
    ,
                           public fvpn::PacketTunHost
#endif
{
  public:
    BridgeClient(OVPNEventHandler eventHandler, OVPNLogHandler logHandler)
        : eventHandler_(eventHandler), logHandler_(logHandler)
    {
    }

    void event(const ClientAPI::Event &ev) override
    {
        @autoreleasepool
        {
            eventHandler_([[OVPNEvent alloc] initWithName:ToNS(ev.name) info:ToNS(ev.info) error:ev.error fatal:ev.fatal]);
        }
    }

    void log(const ClientAPI::LogInfo &info) override
    {
        @autoreleasepool
        {
            NSString *line = [ToNS(info.text) stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
            logHandler_(line);
        }
    }

    void acc_event(const ClientAPI::AppCustomControlMessageEvent &) override
    {
    }

    bool pause_on_connection_timeout() override
    {
        return false;
    }

    void external_pki_cert_request(ClientAPI::ExternalPKICertRequest &req) override
    {
        req.error = true;
        req.errorText = "External PKI wird nicht unterstützt";
    }

    void external_pki_sign_request(ClientAPI::ExternalPKISignRequest &req) override
    {
        req.error = true;
        req.errorText = "External PKI wird nicht unterstützt";
    }

    void set_tunnel_handlers(OVPNSettingsHandler settingsHandler, OVPNPacketWriter packetWriter)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        settingsHandler_ = settingsHandler;
        packetWriter_ = packetWriter;
    }

#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
    TunClientFactory *new_tun_factory(const ExternalTun::Config &conf, const OptionList &) override
    {
        return fvpn::new_packet_tun_factory(conf, link_);
    }

    std::string apply_settings(const fvpn::NetworkSettings &network) override
    {
        OVPNSettingsHandler handler;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            handler = settingsHandler_;
        }
        if (!handler)
            return "kein Paket-Tunnel";
        // The handler completes on another thread, so waiting here cannot deadlock the io thread.
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block NSString *failure = nil;
        @autoreleasepool
        {
            handler(MakeSettings(network), ^(NSString *error) {
                failure = [error copy];
                dispatch_semaphore_signal(done);
            });
        }
        if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC)) != 0)
            return "Zeitüberschreitung beim Setzen der Netzwerkeinstellungen";
        return failure ? ToStd(failure) : std::string();
    }

    void write_packet(const unsigned char *data, size_t size) override
    {
        OVPNPacketWriter writer;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            writer = packetWriter_;
        }
        if (!writer || size == 0)
            return;
        const int version = data[0] >> 4;
        if (version != 4 && version != 6)
            return;
        @autoreleasepool
        {
            writer([NSData dataWithBytes:data length:size], @(version == 6 ? AF_INET6 : AF_INET));
        }
    }

    void receive_packets(std::vector<std::vector<unsigned char>> packets)
    {
        fvpn::packet_tun_receive(link_, std::move(packets));
    }
#endif

    void connect_finished()
    {
#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
        fvpn::packet_tun_reset(link_);
#endif
    }

  private:
    OVPNEventHandler eventHandler_;
    OVPNLogHandler logHandler_;
    std::mutex mutex_;
    OVPNSettingsHandler settingsHandler_;
    OVPNPacketWriter packetWriter_;
#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
    std::shared_ptr<fvpn::PacketTunLink> link_ = fvpn::make_packet_tun_link(*this);
#endif
};

} // namespace

@implementation OVPNEvent
- (instancetype)initWithName:(NSString *)name info:(NSString *)info error:(BOOL)error fatal:(BOOL)fatal
{
    if ((self = [super init]))
    {
        _name = [name copy];
        _info = [info copy];
        _isError = error;
        _isFatal = fatal;
    }
    return self;
}
@end

@implementation OVPNConfiguration
- (instancetype)init
{
    if ((self = [super init]))
    {
        _content = @"";
        _guiVersion = @"FactorVPN";
    }
    return self;
}
@end

@interface OVPNServerEntry ()
- (instancetype)initWithServer:(NSString *)server friendlyName:(NSString *)friendlyName;
@end

@implementation OVPNServerEntry
- (instancetype)initWithServer:(NSString *)server friendlyName:(NSString *)friendlyName
{
    if ((self = [super init]))
    {
        _server = [server copy];
        _friendlyName = [friendlyName copy];
    }
    return self;
}
@end

@interface OVPNProfileInfo ()
- (instancetype)initWithEval:(const ClientAPI::EvalConfig &)eval;
- (instancetype)initWithError:(NSString *)message;
@end

@implementation OVPNProfileInfo
- (instancetype)initWithEval:(const ClientAPI::EvalConfig &)eval
{
    if ((self = [super init]))
    {
        _isError = eval.error;
        _message = ToNS(eval.message);
        _autologin = eval.autologin;
        _externalPKI = eval.externalPki;
        _staticChallenge = ToNS(eval.staticChallenge);
        _staticChallengeEcho = eval.staticChallengeEcho;
        _remoteHost = ToNS(eval.remoteHost);
        _remotePort = ToNS(eval.remotePort);
        _remoteProtocol = ToNS(eval.remoteProto);
        _privateKeyPasswordRequired = eval.privateKeyPasswordRequired;
        _friendlyName = ToNS(eval.friendlyName);
        _userlockedUsername = ToNS(eval.userlockedUsername);
        NSMutableArray<OVPNServerEntry *> *servers = [NSMutableArray arrayWithCapacity:eval.serverList.size()];
        for (const auto &entry : eval.serverList)
            [servers addObject:[[OVPNServerEntry alloc] initWithServer:ToNS(entry.server) friendlyName:ToNS(entry.friendlyName)]];
        _serverList = servers;
    }
    return self;
}

- (instancetype)initWithError:(NSString *)message
{
    if ((self = [super init]))
    {
        _isError = YES;
        _message = [message copy];
        _staticChallenge = @"";
        _remoteHost = @"";
        _remotePort = @"";
        _remoteProtocol = @"";
        _friendlyName = @"";
        _userlockedUsername = @"";
        _serverList = @[];
    }
    return self;
}
@end

@interface OVPNStatus ()
- (instancetype)initWithError:(BOOL)error status:(NSString *)status message:(NSString *)message;
@end

@implementation OVPNStatus
- (instancetype)initWithError:(BOOL)error status:(NSString *)status message:(NSString *)message
{
    if ((self = [super init]))
    {
        _isError = error;
        _status = [status copy];
        _message = [message copy];
    }
    return self;
}

+ (instancetype)fromCore:(const ClientAPI::Status &)status
{
    return [[self alloc] initWithError:status.error status:ToNS(status.status) message:ToNS(status.message)];
}

+ (instancetype)exception:(const char *)what
{
    return [[self alloc] initWithError:YES status:@"BRIDGE_EXCEPTION" message:@(what ?: "unbekannte Ausnahme")];
}
@end

@implementation OVPNRoute
- (instancetype)initWithAddress:(NSString *)address prefixLength:(NSInteger)prefixLength
{
    if ((self = [super init]))
    {
        _address = [address copy];
        _prefixLength = prefixLength;
    }
    return self;
}
@end

@implementation OVPNNetworkSettings
- (instancetype)initWithRemote:(NSString *)remote
{
    if ((self = [super init]))
    {
        _remoteAddress = [remote copy];
        _ipv4PrefixLength = -1;
        _ipv6PrefixLength = -1;
        _includedIPv4Routes = @[];
        _excludedIPv4Routes = @[];
        _includedIPv6Routes = @[];
        _excludedIPv6Routes = @[];
        _dnsServers = @[];
        _dnsMatchDomains = @[];
        _searchDomains = @[];
    }
    return self;
}
@end

@implementation OVPNConnectionInfo
- (instancetype)initWithInfo:(const ClientAPI::ConnectionInfo &)info stats:(const ClientAPI::TransportStats &)stats
{
    if ((self = [super init]))
    {
        _serverHost = ToNS(info.serverHost);
        _serverPort = ToNS(info.serverPort);
        _serverProtocol = ToNS(info.serverProto);
        _serverIP = ToNS(info.serverIp);
        _vpnIPv4 = ToNS(info.vpnIp4);
        _vpnIPv6 = ToNS(info.vpnIp6);
        _bytesIn = stats.bytesIn;
        _bytesOut = stats.bytesOut;
    }
    return self;
}
@end

@implementation OVPNClient
{
    std::unique_ptr<BridgeClient> _client;
}

- (instancetype)initWithEventHandler:(OVPNEventHandler)eventHandler logHandler:(OVPNLogHandler)logHandler
{
    if ((self = [super init]))
    {
        _client = std::make_unique<BridgeClient>(eventHandler, logHandler);
    }
    return self;
}

- (OVPNProfileInfo *)applyConfiguration:(OVPNConfiguration *)configuration
{
    try
    {
        ClientAPI::Config config;
        config.content = configuration.profileData ? FromData(configuration.profileData) : ToStd(configuration.content);
        config.privateKeyPassword = FromData(configuration.privateKeyPassword);
        WipeOnExit wipeContent{config.content};
        WipeOnExit wipePassphrase{config.privateKeyPassword};
        config.guiVersion = ToStd(configuration.guiVersion);
        config.connTimeout = static_cast<int>(configuration.connectTimeout);
        config.disableClientCert = configuration.disableClientCertificate;
        config.enableNonPreferredDCAlgorithms = configuration.allowNonPreferredDataCiphers;
        if (configuration.serverOverride)
            config.serverOverride = ToStd(configuration.serverOverride);
        if (configuration.portOverride)
            config.portOverride = ToStd(configuration.portOverride);
        if (configuration.protocolOverride)
            config.protoOverride = ToStd(configuration.protocolOverride);
        // Fixed by SPEC 6; not configurable per profile.
        config.enableLegacyAlgorithms = false;
        config.tlsVersionMinOverride = "tls_1_2";
        config.tlsCertProfileOverride = "preferred";
        config.compressionMode = "no";
        config.retryOnAuthFailed = false;
        config.autologinSessions = true;
        return [[OVPNProfileInfo alloc] initWithEval:_client->eval_config(config)];
    }
    catch (const std::exception &e)
    {
        return [[OVPNProfileInfo alloc] initWithError:@(e.what())];
    }
    catch (...)
    {
        return [[OVPNProfileInfo alloc] initWithError:@"unbekannte Ausnahme"];
    }
}

- (nullable OVPNStatus *)provideCreds:(ClientAPI::ProvideCreds &)creds
{
    try
    {
        ClientAPI::Status status = _client->provide_creds(creds);
        Wipe(creds.password);
        return status.error ? [OVPNStatus fromCore:status] : nil;
    }
    catch (const std::exception &e)
    {
        Wipe(creds.password);
        return [OVPNStatus exception:e.what()];
    }
    catch (...)
    {
        Wipe(creds.password);
        return [OVPNStatus exception:nullptr];
    }
}

- (nullable OVPNStatus *)provideUsername:(NSString *)username password:(NSString *)password
{
    ClientAPI::ProvideCreds creds;
    creds.username = ToStd(username);
    creds.password = ToStd(password);
    return [self provideCreds:creds];
}

- (nullable OVPNStatus *)provideUsername:(NSString *)username passwordProvider:(OVPNPasswordProvider)provider
{
    ClientAPI::ProvideCreds creds;
    creds.username = ToStd(username);
    OVPNPasswordProvider block = [provider copy];
    creds.passwordProvider = [block]() -> std::string {
        @autoreleasepool
        {
            return ToStd(block());
        }
    };
    return [self provideCreds:creds];
}

- (nullable OVPNStatus *)provideUsername:(NSString *)username passwordData:(NSData *)password
{
    ClientAPI::ProvideCreds creds;
    creds.username = ToStd(username);
    creds.password = FromData(password);
    return [self provideCreds:creds];
}

- (nullable OVPNStatus *)provideUsername:(NSString *)username passwordDataProvider:(OVPNPasswordDataProvider)provider
{
    ClientAPI::ProvideCreds creds;
    creds.username = ToStd(username);
    OVPNPasswordDataProvider block = [provider copy];
    creds.passwordProvider = [block]() -> std::string {
        @autoreleasepool
        {
            NSMutableData *data = block();
            std::string password = FromData(data);
            WipeIfMutable(data);
            return password;
        }
    };
    return [self provideCreds:creds];
}

- (nullable OVPNStatus *)provideUsername:(NSString *)username passwordData:(NSData *)password
                    responseDataProvider:(OVPNPasswordDataProvider)responseProvider
{
    ClientAPI::ProvideCreds creds;
    creds.username = ToStd(username);
    creds.password = FromData(password);
    OVPNPasswordDataProvider block = [responseProvider copy];
    creds.responseProvider = [block]() -> std::string {
        @autoreleasepool
        {
            NSMutableData *data = block();
            std::string response = FromData(data);
            WipeIfMutable(data);
            return response;
        }
    };
    return [self provideCreds:creds];
}

- (void)pauseWithReason:(NSString *)reason
{
    try
    {
        _client->pause(ToStd(reason));
    }
    catch (...)
    {
    }
}

- (void)resume
{
    try
    {
        _client->resume();
    }
    catch (...)
    {
    }
}

- (OVPNStatus *)connect
{
    try
    {
        ClientAPI::Status status = _client->connect();
        _client->connect_finished();
        return [OVPNStatus fromCore:status];
    }
    catch (const std::exception &e)
    {
        return [OVPNStatus exception:e.what()];
    }
    catch (...)
    {
        return [OVPNStatus exception:nullptr];
    }
}

- (void)stop
{
    try
    {
        _client->stop();
    }
    catch (...)
    {
    }
}

- (void)reconnectAfter:(NSInteger)seconds
{
    try
    {
        _client->reconnect(static_cast<int>(seconds));
    }
    catch (...)
    {
    }
}

- (BOOL)hasSessionToken
{
    try
    {
        ClientAPI::SessionToken token;
        const bool defined = _client->session_token(token);
        Wipe(token.session_id);
        return defined;
    }
    catch (...)
    {
        return NO;
    }
}

- (void)setSettingsHandler:(OVPNSettingsHandler)settingsHandler packetWriter:(OVPNPacketWriter)packetWriter
{
    _client->set_tunnel_handlers([settingsHandler copy], [packetWriter copy]);
}

- (void)receivePackets:(NSArray<NSData *> *)packets
{
#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
    std::vector<std::vector<unsigned char>> copies;
    copies.reserve(packets.count);
    for (NSData *p in packets)
    {
        const auto *bytes = static_cast<const unsigned char *>(p.bytes);
        copies.emplace_back(bytes, bytes + p.length);
    }
    _client->receive_packets(std::move(copies));
#endif
}

- (nullable OVPNConnectionInfo *)connectionInfo
{
    try
    {
        const ClientAPI::ConnectionInfo info = _client->connection_info();
        if (!info.defined)
            return nil;
        return [[OVPNConnectionInfo alloc] initWithInfo:info stats:_client->transport_stats()];
    }
    catch (...)
    {
        return nil;
    }
}

+ (NSString *)coreVersion
{
    return ToNS(ClientAPI::OpenVPNClientHelper::platform());
}
@end
