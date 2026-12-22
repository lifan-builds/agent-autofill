// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

// The login Keychain partitions locally signed clients by cdhash even with
// an explicit certificate requirement. This item's client survives upgrades.
// Its only channel is the private socket pair created by the signed broker.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <sys/socket.h>
#import <sys/un.h>
#import <unistd.h>

static BOOL broker(void) {
    audit_token_t token;
    socklen_t len = sizeof(token);
    if (getsockopt(STDIN_FILENO, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) ||
        len != sizeof(token) || token.val[5] != getppid() || token.val[1] != geteuid()) return NO;
    NSDictionary *attributes = @{
        (__bridge id)kSecGuestAttributeAudit: [NSData dataWithBytes:&token length:sizeof(token)]
    };
    SecCodeRef peer;
    SecRequirementRef requirement;
    return SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes, 0, &peer) == 0
        && SecRequirementCreateWithString(CFSTR("identifier \"com.lifanbuilds.agent-autofill-rs\" "
                                              "and certificate leaf = H\"" BROKER_CERT "\""),
                                          0, &requirement) == 0
        && SecCodeCheckValidity(peer, kSecCSStrictValidate, requirement) == 0;
}

int main(void) {
    @autoreleasepool {
        if (!broker()) return 1;
        NSFileHandle *socket = [[NSFileHandle alloc] initWithFileDescriptor:STDIN_FILENO];
        NSData *op = [socket readDataOfLength:1];
        if (op.length != 1) return 1;
        char action = *(const char *)op.bytes;
        if (SecKeychainSetUserInteractionAllowed(action == 'A')) return 1;
        NSDictionary *item = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: @"agent-autofill",
            (__bridge id)kSecAttrAccount: @"vault:v1"
        };
        NSMutableDictionary *query = item.mutableCopy;
        CFTypeRef value = NULL;
        OSStatus status;
        if (action == 'R' || action == 'A') {
            query[(__bridge id)kSecReturnData] = @YES;
            status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &value);
        } else if (action == 'W') {
            NSData *input = [socket readDataToEndOfFile];
            if (!input.length) return 1;
            query[(__bridge id)kSecValueData] = input;
            status = SecItemAdd((__bridge CFDictionaryRef)query, NULL);
            if (status == errSecDuplicateItem) {
                NSDictionary *update = @{(__bridge id)kSecValueData: input};
                status = SecItemUpdate((__bridge CFDictionaryRef)item, (__bridge CFDictionaryRef)update);
            }
        } else {
            return 1;
        }
        [socket writeData:[NSData dataWithBytes:&status length:sizeof(status)]];
        if (status == errSecSuccess && value) [socket writeData:CFBridgingRelease(value)];
    }
    return 0;
}
