// Objective-C interface to OpenVPN 3 Core. No C++ types cross this header.

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Called by the core on its own thread for every handshake that sends a password.
typedef NSString *_Nonnull (^OVPNPasswordProvider)(void) NS_SWIFT_SENDABLE;

NS_SWIFT_SENDABLE
@interface OVPNEvent : NSObject
@property (nonatomic, readonly, copy) NSString *name;
@property (nonatomic, readonly, copy) NSString *info;
@property (nonatomic, readonly) BOOL isError;
@property (nonatomic, readonly) BOOL isFatal;
- (instancetype)initWithName:(NSString *)name info:(NSString *)info error:(BOOL)error fatal:(BOOL)fatal NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;
@end

typedef void (^OVPNEventHandler)(OVPNEvent *event) NS_SWIFT_SENDABLE;
typedef void (^OVPNLogHandler)(NSString *line) NS_SWIFT_SENDABLE;

NS_SWIFT_SENDABLE
@interface OVPNConfiguration : NSObject
@property (nonatomic, copy) NSString *content;
@property (nonatomic, copy) NSString *guiVersion;
/// AES-CBC with HMAC for older servers (SPEC 6, "Kompatibel"). Off by default.
@property (nonatomic) BOOL allowNonPreferredDataCiphers;
/// Needed for profiles without a client certificate, else the core asks for external PKI.
@property (nonatomic) BOOL disableClientCertificate;
/// 0 means the core default.
@property (nonatomic) NSInteger connectTimeout;
@end

NS_SWIFT_SENDABLE
@interface OVPNProfileInfo : NSObject
@property (nonatomic, readonly) BOOL isError;
@property (nonatomic, readonly, copy) NSString *message;
@property (nonatomic, readonly) BOOL autologin;
@property (nonatomic, readonly) BOOL externalPKI;
@property (nonatomic, readonly, copy) NSString *staticChallenge;
@property (nonatomic, readonly) BOOL staticChallengeEcho;
@property (nonatomic, readonly, copy) NSString *remoteHost;
@property (nonatomic, readonly, copy) NSString *remotePort;
@property (nonatomic, readonly, copy) NSString *remoteProtocol;
- (instancetype)init NS_UNAVAILABLE;
@end

NS_SWIFT_SENDABLE
@interface OVPNStatus : NSObject
@property (nonatomic, readonly) BOOL isError;
@property (nonatomic, readonly, copy) NSString *status;
@property (nonatomic, readonly, copy) NSString *message;
- (instancetype)init NS_UNAVAILABLE;
@end

NS_SWIFT_SENDABLE
@interface OVPNRoute : NSObject
@property (nonatomic, readonly, copy) NSString *address;
@property (nonatomic, readonly) NSInteger prefixLength;
- (instancetype)init NS_UNAVAILABLE;
@end

/// Settings pushed by the server, collected by the core's TunBuilderCapture.
NS_SWIFT_SENDABLE
@interface OVPNNetworkSettings : NSObject
@property (nonatomic, readonly, copy) NSString *remoteAddress;
@property (nonatomic, readonly, copy, nullable) NSString *ipv4Address;
@property (nonatomic, readonly) NSInteger ipv4PrefixLength;
@property (nonatomic, readonly, copy, nullable) NSString *ipv6Address;
@property (nonatomic, readonly) NSInteger ipv6PrefixLength;
@property (nonatomic, readonly) BOOL redirectIPv4;
@property (nonatomic, readonly) BOOL redirectIPv6;
@property (nonatomic, readonly) BOOL blockIPv6;
@property (nonatomic, readonly, copy) NSArray<OVPNRoute *> *includedIPv4Routes;
@property (nonatomic, readonly, copy) NSArray<OVPNRoute *> *excludedIPv4Routes;
@property (nonatomic, readonly, copy) NSArray<OVPNRoute *> *includedIPv6Routes;
@property (nonatomic, readonly, copy) NSArray<OVPNRoute *> *excludedIPv6Routes;
@property (nonatomic, readonly, copy) NSArray<NSString *> *dnsServers;
/// Domains whose queries go to the VPN DNS servers (split DNS); empty means all.
@property (nonatomic, readonly, copy) NSArray<NSString *> *dnsMatchDomains;
@property (nonatomic, readonly, copy) NSArray<NSString *> *searchDomains;
@property (nonatomic, readonly) NSInteger mtu;
- (instancetype)init NS_UNAVAILABLE;
@end

NS_SWIFT_SENDABLE
@interface OVPNConnectionInfo : NSObject
@property (nonatomic, readonly, copy) NSString *serverHost;
@property (nonatomic, readonly, copy) NSString *serverPort;
@property (nonatomic, readonly, copy) NSString *serverProtocol;
@property (nonatomic, readonly, copy) NSString *serverIP;
@property (nonatomic, readonly, copy) NSString *vpnIPv4;
@property (nonatomic, readonly, copy) NSString *vpnIPv6;
@property (nonatomic, readonly) int64_t bytesIn;
@property (nonatomic, readonly) int64_t bytesOut;
- (instancetype)init NS_UNAVAILABLE;
@end

/// Called on the core thread. Call `completion` exactly once, from any thread, with nil on success.
typedef void (^OVPNSettingsCompletion)(NSString *_Nullable error) NS_SWIFT_SENDABLE;
typedef void (^OVPNSettingsHandler)(OVPNNetworkSettings *settings, OVPNSettingsCompletion completion) NS_SWIFT_SENDABLE;
/// Called on the core thread with one IP packet and its address family (AF_INET or AF_INET6).
typedef void (^OVPNPacketWriter)(NSData *packet, NSNumber *family) NS_SWIFT_SENDABLE;

/// One client session. `connect` blocks; `stop` and `reconnectAfter:` may be called from any thread.
NS_SWIFT_SENDABLE
@interface OVPNClient : NSObject
- (instancetype)initWithEventHandler:(OVPNEventHandler)eventHandler logHandler:(OVPNLogHandler)logHandler NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

- (OVPNProfileInfo *)applyConfiguration:(OVPNConfiguration *)configuration;
/// A fixed password, sent unchanged on every handshake.
- (nullable OVPNStatus *)provideUsername:(NSString *)username password:(NSString *)password;
/// The provider is asked for a fresh password on every handshake.
- (nullable OVPNStatus *)provideUsername:(NSString *)username passwordProvider:(OVPNPasswordProvider)provider;
- (OVPNStatus *)connect;
- (void)stop;
- (void)reconnectAfter:(NSInteger)seconds;
/// Packet tunnel mode (OPENVPN_EXTERNAL_TUN_FACTORY). Set both before `connect`.
- (void)setSettingsHandler:(OVPNSettingsHandler)settingsHandler packetWriter:(OVPNPacketWriter)packetWriter;
/// Packets read from the tunnel interface; may be called from any thread.
- (void)receivePackets:(NSArray<NSData *> *)packets;
/// nil while not connected.
- (nullable OVPNConnectionInfo *)connectionInfo;

/// True while the server has handed out an auth token that replaces the password.
@property (nonatomic, readonly) BOOL hasSessionToken;

+ (NSString *)coreVersion;
@end

NS_ASSUME_NONNULL_END
