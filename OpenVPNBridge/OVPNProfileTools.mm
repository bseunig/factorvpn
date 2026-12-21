#import "OVPNProfileTools.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <memory>
#include <string>

namespace {

struct BIODeleter { void operator()(BIO *b) const { BIO_free(b); } };
struct X509Deleter { void operator()(X509 *x) const { X509_free(x); } };
struct PKCS12Deleter { void operator()(PKCS12 *p) const { PKCS12_free(p); } };
struct PKeyDeleter { void operator()(EVP_PKEY *k) const { EVP_PKEY_free(k); } };
struct StackDeleter { void operator()(STACK_OF(X509) *s) const { sk_X509_pop_free(s, X509_free); } };
using BIOPtr = std::unique_ptr<BIO, BIODeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

NSString *BIOString(BIO *bio)
{
    char *bytes = nullptr;
    long length = BIO_get_mem_data(bio, &bytes);
    if (length <= 0 || !bytes)
        return @"";
    return [[NSString alloc] initWithBytes:bytes length:(NSUInteger)length encoding:NSUTF8StringEncoding] ?: @"";
}

NSString *Subject(X509 *x)
{
    BIOPtr bio(BIO_new(BIO_s_mem()));
    if (!bio)
        return @"";
    X509_NAME_print_ex(bio.get(), X509_get_subject_name(x), 0, XN_FLAG_RFC2253 & ~ASN1_STRFLGS_ESC_MSB);
    return BIOString(bio.get());
}

bool AppendPEM(BIO *out, X509 *x)
{
    return PEM_write_bio_X509(out, x) == 1;
}

} // namespace

@implementation OVPNCertificateSummary
- (instancetype)initWithCertificate:(X509 *)x
{
    if ((self = [super init]))
    {
        _subject = Subject(x);
        int mdnid = NID_undef, pknid = NID_undef, secbits = 0;
        uint32_t flags = 0;
        _signatureDigest = @"";
        if (X509_get_signature_info(x, &mdnid, &pknid, &secbits, &flags) == 1 && mdnid != NID_undef)
        {
            const char *sn = OBJ_nid2sn(mdnid);
            _signatureDigest = sn ? @(sn) : @"";
        }
        _keyType = @"";
        EVP_PKEY *key = X509_get0_pubkey(x);
        if (key)
        {
            int base = EVP_PKEY_get_base_id(key);
            const char *sn = OBJ_nid2sn(base);
            _keyType = base == EVP_PKEY_RSA || base == EVP_PKEY_RSA_PSS ? @"RSA" : (sn ? @(sn) : @"");
            _keyBits = EVP_PKEY_get_bits(key);
        }
        _isSelfSigned = X509_check_issued(x, x) == X509_V_OK;
    }
    return self;
}
@end

@implementation OVPNPKCS12Contents
- (instancetype)initWithStatus:(OVPNPKCS12Status)status
{
    if ((self = [super init]))
    {
        _status = status;
        _certificatePEM = @"";
        _privateKeyPEM = [NSMutableData data];
        _caPEM = @"";
    }
    return self;
}

- (instancetype)initWithCertificate:(NSString *)certificate key:(NSMutableData *)key ca:(NSString *)ca
{
    if ((self = [self initWithStatus:OVPNPKCS12StatusOK]))
    {
        _certificatePEM = [certificate copy];
        _privateKeyPEM = key;
        _caPEM = [ca copy];
    }
    return self;
}
@end

@implementation OVPNProfileTools

+ (NSArray<OVPNCertificateSummary *> *)certificatesInPEM:(NSData *)pem parseFailures:(NSInteger *)parseFailures
{
    NSMutableArray<OVPNCertificateSummary *> *result = [NSMutableArray array];
    NSInteger failures = 0;
    // Count the PEM headers so that a certificate OpenSSL cannot read is reported, not silently ignored.
    NSString *text = [[NSString alloc] initWithData:pem encoding:NSUTF8StringEncoding] ?: @"";
    NSInteger expected = (NSInteger)[text componentsSeparatedByString:@"-----BEGIN CERTIFICATE-----"].count - 1;
    BIOPtr bio(BIO_new_mem_buf(pem.bytes, (int)pem.length));
    if (bio)
    {
        while (true)
        {
            X509Ptr x(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
            if (!x)
                break;
            [result addObject:[[OVPNCertificateSummary alloc] initWithCertificate:x.get()]];
        }
        ERR_clear_error();
    }
    failures = MAX(0, expected - (NSInteger)result.count);
    if (parseFailures)
        *parseFailures = failures;
    return result;
}

+ (OVPNPKCS12Contents *)openPKCS12:(NSData *)data password:(NSData *)password
{
    BIOPtr in(BIO_new_mem_buf(data.bytes, (int)data.length));
    if (!in)
        return [[OVPNPKCS12Contents alloc] initWithStatus:OVPNPKCS12StatusInvalid];
    std::unique_ptr<PKCS12, PKCS12Deleter> p12(d2i_PKCS12_bio(in.get(), nullptr));
    if (!p12)
    {
        ERR_clear_error();
        return [[OVPNPKCS12Contents alloc] initWithStatus:OVPNPKCS12StatusInvalid];
    }
    std::string pass(static_cast<const char *>(password.bytes), password.length);
    struct Wiper
    {
        std::string &s;
        ~Wiper() { OPENSSL_cleanse(s.data(), s.size()); }
    } wiper{pass};
    if (PKCS12_mac_present(p12.get()) && PKCS12_verify_mac(p12.get(), pass.c_str(), (int)pass.size()) != 1
        && !(pass.empty() && PKCS12_verify_mac(p12.get(), nullptr, 0) == 1))
    {
        ERR_clear_error();
        return [[OVPNPKCS12Contents alloc] initWithStatus:OVPNPKCS12StatusWrongPassword];
    }
    EVP_PKEY *rawKey = nullptr;
    X509 *rawCert = nullptr;
    STACK_OF(X509) *rawCA = nullptr;
    if (PKCS12_parse(p12.get(), pass.c_str(), &rawKey, &rawCert, &rawCA) != 1)
    {
        ERR_clear_error();
        // Without the legacy provider, RC2/RC4-encrypted files (old exports) cannot be read.
        return [[OVPNPKCS12Contents alloc] initWithStatus:OVPNPKCS12StatusInvalid];
    }
    std::unique_ptr<EVP_PKEY, PKeyDeleter> key(rawKey);
    X509Ptr cert(rawCert);
    std::unique_ptr<STACK_OF(X509), StackDeleter> ca(rawCA);
    if (!key || !cert)
        return [[OVPNPKCS12Contents alloc] initWithStatus:OVPNPKCS12StatusInvalid];

    BIOPtr certOut(BIO_new(BIO_s_mem()));
    BIOPtr caOut(BIO_new(BIO_s_mem()));
    // Secure memory BIO: OpenSSL clears it on free.
    BIOPtr keyOut(BIO_new(BIO_s_secmem()));
    if (!certOut || !caOut || !keyOut || !AppendPEM(certOut.get(), cert.get())
        || PEM_write_bio_PrivateKey(keyOut.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
    {
        ERR_clear_error();
        return [[OVPNPKCS12Contents alloc] initWithStatus:OVPNPKCS12StatusInvalid];
    }
    for (int i = 0; ca && i < sk_X509_num(ca.get()); ++i)
        AppendPEM(caOut.get(), sk_X509_value(ca.get(), i));
    char *keyBytes = nullptr;
    long keyLength = BIO_get_mem_data(keyOut.get(), &keyBytes);
    NSMutableData *keyData = [NSMutableData dataWithBytes:keyBytes length:keyLength > 0 ? (NSUInteger)keyLength : 0];
    return [[OVPNPKCS12Contents alloc] initWithCertificate:BIOString(certOut.get()) key:keyData ca:BIOString(caOut.get())];
}

@end
