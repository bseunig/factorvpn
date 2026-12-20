#import "OVPNClient.h"

#include <exception>
#include <memory>
#include <string>

#include <client/ovpncli.hpp>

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

class BridgeClient final : public ClientAPI::OpenVPNClient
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

  private:
    OVPNEventHandler eventHandler_;
    OVPNLogHandler logHandler_;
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
        config.content = ToStd(configuration.content);
        config.guiVersion = ToStd(configuration.guiVersion);
        config.connTimeout = static_cast<int>(configuration.connectTimeout);
        config.disableClientCert = configuration.disableClientCertificate;
        config.enableNonPreferredDCAlgorithms = configuration.allowNonPreferredDataCiphers;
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

- (OVPNStatus *)connect
{
    try
    {
        return [OVPNStatus fromCore:_client->connect()];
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

+ (NSString *)coreVersion
{
    return ToNS(ClientAPI::OpenVPNClientHelper::platform());
}
@end
