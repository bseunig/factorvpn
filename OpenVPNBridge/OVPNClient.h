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
/// True while the server has handed out an auth token that replaces the password.
@property (nonatomic, readonly) BOOL hasSessionToken;

+ (NSString *)coreVersion;
@end

NS_ASSUME_NONNULL_END
