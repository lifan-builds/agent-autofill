// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

// Local builds only. codesign(1) can omit untrusted self-signed identities from
// its search. Give Security.framework the exact SecIdentity instead of changing
// trust settings. These signing SPI declarations are absent from the public SDK.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>

extern const CFStringRef kSecCodeSignerIdentifier, kSecCodeSignerIdentity, kSecCodeSignerRequirements;
extern const CFStringRef kSecCodeSignerFlags;
extern OSStatus SecCodeSignerCreate(CFDictionaryRef, SecCSFlags, CFTypeRef *);
extern OSStatus SecCodeSignerAddSignature(CFTypeRef, SecStaticCodeRef, SecCSFlags);

static void check(OSStatus status) {
    if (status != errSecSuccess) {
        fprintf(stderr, "Local code signing failed (OSStatus %d).\n", (int)status);
        exit(1);
    }
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 4) return 2;
        check(SecKeychainSetUserInteractionAllowed(false));
        SecKeychainRef keychain;
        check(SecKeychainOpen(argv[1], &keychain));
        NSData *der = [NSData dataWithContentsOfFile:@(argv[2])];
        if (!der) return 1;
        SecCertificateRef cert = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)der);
        if (!cert || ![CFBridgingRelease(SecCertificateCopySubjectSummary(cert))
                        isEqual:@"Agent Autofill Local Code Signing"]) return 1;

        BOOL provision = strcmp(argv[3], "--import") == 0;
        NSURL *file;
        if (provision) {
            // Import directly from a pipe. Only the public certificate lives on disk.
            NSData *key = [[NSFileHandle fileHandleWithStandardInput] readDataToEndOfFile];
            SecItemImportExportKeyParameters params = {
                .version = SEC_KEY_IMPORT_EXPORT_PARAMS_VERSION,
                .keyUsage = (__bridge CFArrayRef)@[(__bridge id)kSecAttrCanSign],
                .keyAttributes = (__bridge CFArrayRef)@[
                    (__bridge id)kSecAttrIsPermanent, (__bridge id)kSecAttrIsSensitive],
            };
            check(SecItemImport((__bridge CFDataRef)key, NULL, NULL, NULL, 0, &params, keychain, NULL));
            check(SecCertificateAddToKeychain(cert, keychain));
            file = [[NSURL fileURLWithPath:@(argv[2])].URLByDeletingLastPathComponent
                    URLByAppendingPathComponent:@"agent-autofill-keychain"];
        } else {
            file = [NSURL fileURLWithPath:@(argv[3])];
            if (![file.lastPathComponent isEqual:@"agent-autofill-rs"]) return 2;
            // Older brokers do not implement the authenticated Keychain channel.
            NSData *image = [NSData dataWithContentsOfURL:file options:NSDataReadingMappedIfSafe error:nil];
            NSData *client = [@"agent-autofill-keychain" dataUsingEncoding:NSUTF8StringEncoding];
            if (!image || [image rangeOfData:client options:0 range:NSMakeRange(0, image.length)].location == NSNotFound) {
                fprintf(stderr, "Build the current Agent Autofill broker before setup-signing.\n");
                return 2;
            }
        }
        SecIdentityRef identity;
        check(SecIdentityCreateWithCertificate(keychain, cert, &identity));
        // The certificate hash in Apple's requirement language is SHA-1.
        unsigned char digest[CC_SHA1_DIGEST_LENGTH];
        CC_SHA1(der.bytes, (CC_LONG)der.length, digest);
        NSMutableString *pin = [NSMutableString string];
        for (size_t i = 0; i < sizeof(digest); ++i) [pin appendFormat:@"%02x", digest[i]];
        NSString *identifier = provision ? @"com.lifanbuilds.agent-autofill-rs.keychain"
                                         : @"com.lifanbuilds.agent-autofill-rs";
        NSString *requirement = [NSString stringWithFormat:
            @"designated => identifier \"%@\" and certificate leaf = H\"%@\"", identifier, pin];
        NSDictionary *options = @{
            (__bridge id)kSecCodeSignerIdentity: (__bridge id)identity,
            (__bridge id)kSecCodeSignerIdentifier: identifier,
            (__bridge id)kSecCodeSignerRequirements: requirement,
            (__bridge id)kSecCodeSignerFlags: @(kSecCodeSignatureRuntime),
        };
        CFTypeRef signer;
        check(SecCodeSignerCreate((__bridge CFDictionaryRef)options, 0, &signer));
        SecStaticCodeRef code;
        check(SecStaticCodeCreateWithPath((__bridge CFURLRef)file, 0, &code));
        check(SecCodeSignerAddSignature(signer, code, 0));
    }
    return 0;
}
