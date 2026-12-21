// Profile checks with OpenSSL for the import in the app (SPEC 6, 7). No C++ types cross this header.

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

NS_SWIFT_SENDABLE
@interface OVPNCertificateSummary : NSObject
@property (nonatomic, readonly, copy) NSString *subject;
/// Digest of the signature, e.g. "SHA256", "SHA1", "MD5"; empty if unknown (e.g. Ed25519).
@property (nonatomic, readonly, copy) NSString *signatureDigest;
/// "RSA", "EC", "ED25519", …
@property (nonatomic, readonly, copy) NSString *keyType;
@property (nonatomic, readonly) NSInteger keyBits;
@property (nonatomic, readonly) BOOL isSelfSigned;
- (instancetype)init NS_UNAVAILABLE;
@end

typedef NS_ENUM(NSInteger, OVPNPKCS12Status) {
    OVPNPKCS12StatusOK = 0,
    OVPNPKCS12StatusWrongPassword,
    OVPNPKCS12StatusInvalid,
};

NS_SWIFT_SENDABLE
@interface OVPNPKCS12Contents : NSObject
@property (nonatomic, readonly) OVPNPKCS12Status status;
@property (nonatomic, readonly, copy) NSString *certificatePEM;
/// Unencrypted; ends up only in the protected keychain item. NSMutableData so the caller can overwrite it.
@property (nonatomic, readonly, strong) NSMutableData *privateKeyPEM;
@property (nonatomic, readonly, copy) NSString *caPEM;
- (instancetype)init NS_UNAVAILABLE;
@end

@interface OVPNProfileTools : NSObject
/// All certificates of a PEM block; certificates that fail to parse are skipped, `parseFailures` counts them.
+ (NSArray<OVPNCertificateSummary *> *)certificatesInPEM:(NSData *)pem parseFailures:(NSInteger *_Nullable)parseFailures;
/// Splits a PKCS#12 file into PEM; the password may be empty.
+ (OVPNPKCS12Contents *)openPKCS12:(NSData *)data password:(NSData *)password;
@end

NS_ASSUME_NONNULL_END
