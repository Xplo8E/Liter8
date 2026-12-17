#!/bin/sh
# Host self-test for l8icloud.dylib: verifies all 3 gate layers (target
# process name, lstat enable markers and permissions, narrow rewrite predicate)
# plus SecItemAdd/SecItemUpdate memory ownership, query preservation, and NULL
# pass-through on macOS without dyld interposition.
#
# Compile and execution exit codes are never masked by pipelines.
set -eu

BASE="$(cd "$(dirname "$0")" && pwd)"
SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8icloud-test.XXXXXX")
trap 'rm -rf "$SANDBOX"' EXIT

TEST_SRC="$SANDBOX/host_test_main.m"
TEST_BIN="$SANDBOX/l8icloud-host-test"
VARJB_MARKER="$SANDBOX/varjb-marker"
USRLIB_MARKER="$SANDBOX/usrlib-marker"

cat > "$TEST_SRC" <<'EOF'
#import <Foundation/Foundation.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "l8icloud.m"

static int g_failures = 0;

typedef struct {
    int add_calls;
    int update_calls;
    CFDictionaryRef last_add_attrs;
    CFTypeRef *last_add_result_ptr;
    CFDictionaryRef last_update_query;
    CFDictionaryRef last_update_attrs;
    OSStatus next_status;
    CFTypeRef stub_out_result;

    bool saw_has_access_control;
    bool saw_has_accessible;
    bool saw_accessible_is_cku;
    bool saw_accessible_is_akpu;
    bool saw_preserved_service;
    bool saw_preserved_data;
    CFIndex rewritten_copy_retain_count;
} StubState;

static StubState g_stub;

static void reset_stub(OSStatus status)
{
    memset(&g_stub, 0, sizeof(g_stub));
    g_stub.next_status = status;
}

static void inspect_attrs_snapshot(CFDictionaryRef attrs)
{
    if (attrs == NULL || CFGetTypeID(attrs) != CFDictionaryGetTypeID()) {
        return;
    }
    g_stub.saw_has_access_control =
        CFDictionaryContainsKey(attrs, kSecAttrAccessControl);
    CFTypeRef acc = CFDictionaryGetValue(attrs, kSecAttrAccessible);
    g_stub.saw_has_accessible = (acc != NULL);
    if (acc != NULL) {
        g_stub.saw_accessible_is_cku =
            CFEqual(acc, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
        g_stub.saw_accessible_is_akpu =
            CFEqual(acc, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly);
    }
    CFTypeRef svc = CFDictionaryGetValue(attrs, kSecAttrService);
    if (svc != NULL) {
        g_stub.saw_preserved_service =
            CFEqual(svc, CFSTR("com.apple.gs.icloud.storage.buy"));
    }
    CFTypeRef data = CFDictionaryGetValue(attrs, kSecValueData);
    if (data != NULL && CFGetTypeID(data) == CFDataGetTypeID()) {
        const UInt8 expected[] = "grandslam-token";
        CFDataRef d = (CFDataRef)data;
        g_stub.saw_preserved_data =
            ((size_t)CFDataGetLength(d) == sizeof(expected) - 1 &&
             memcmp(CFDataGetBytePtr(d), expected, sizeof(expected) - 1) == 0);
    }
    g_stub.rewritten_copy_retain_count = CFGetRetainCount(attrs);
}

static OSStatus stub_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result)
{
    g_stub.add_calls++;
    g_stub.last_add_attrs = attributes;
    g_stub.last_add_result_ptr = result;
    inspect_attrs_snapshot(attributes);
    if (result != NULL && g_stub.stub_out_result != NULL) {
        *result = CFRetain(g_stub.stub_out_result);
    }
    return g_stub.next_status;
}

static OSStatus stub_SecItemUpdate(CFDictionaryRef query,
                                   CFDictionaryRef attributesToUpdate)
{
    g_stub.update_calls++;
    g_stub.last_update_query = query;
    g_stub.last_update_attrs = attributesToUpdate;
    inspect_attrs_snapshot(attributesToUpdate);
    return g_stub.next_status;
}

static void check(const char *name, bool cond)
{
    printf("%-64s %s\n", name, cond ? "ok" : "FAIL");
    if (!cond) {
        g_failures++;
    }
}

static void create_marker(const char *path, mode_t mode)
{
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        perror("fopen marker");
        exit(1);
    }
    fclose(fp);
    if (chmod(path, mode) != 0) {
        perror("chmod marker");
        exit(1);
    }
}

static void clear_markers(void)
{
    unlink(L8ICLOUD_MARKER_VARJB);
    unlink(L8ICLOUD_MARKER_USRLIB);
    rmdir(L8ICLOUD_MARKER_VARJB);
    rmdir(L8ICLOUD_MARKER_USRLIB);
}

static CFDictionaryRef make_dict(const void **keys, const void **values,
                                 CFIndex count)
{
    return CFDictionaryCreate(kCFAllocatorDefault, keys, values, count,
                              &kCFTypeDictionaryKeyCallBacks,
                              &kCFTypeDictionaryValueCallBacks);
}

static int g_acd_calls = 0;
static BOOL g_acd_last_touchid = NO;
static BOOL g_acd_last_syncable = NO;
static id g_acd_last_accessibility = nil;

@interface ACDKeychainManager : NSObject
+ (void)_setItem:(id)item
  forServiceName:(id)serviceName
        username:(id)username
     accessGroup:(id)accessGroup
   accessibility:(id)accessibility
        syncable:(BOOL)syncable
 requiresTouchID:(BOOL)requiresTouchID
         options:(id)options
           error:(id *)error;
@end

@implementation ACDKeychainManager
+ (void)_setItem:(id)item
  forServiceName:(id)serviceName
        username:(id)username
     accessGroup:(id)accessGroup
   accessibility:(id)accessibility
        syncable:(BOOL)syncable
 requiresTouchID:(BOOL)requiresTouchID
         options:(id)options
           error:(id *)error
{
    (void)item; (void)serviceName; (void)username; (void)accessGroup;
    (void)options; (void)error;
    g_acd_calls++;
    g_acd_last_syncable = syncable;
    g_acd_last_touchid = requiresTouchID;
    g_acd_last_accessibility = accessibility;
}
@end

static void dummy_acd_imp(void) {}

static bool test_bad_acd_encoding(const char *className, const char *types)
{
    Class cls = objc_allocateClassPair([NSObject class], className, 0);
    if (cls == Nil) return false;
    SEL sel = sel_registerName(
        "_setItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:options:error:");
    Class meta = object_getClass((id)cls);
    BOOL added = class_addMethod(meta, sel, (IMP)dummy_acd_imp, types);
    objc_registerClassPair(cls);
    if (!added) return false;
    Method m = class_getClassMethod(cls, sel);
    BOOL installed = l8icloud_install_acd_swizzle_for_class(cls);
    return !installed && m != NULL &&
           method_getImplementation(m) == (IMP)dummy_acd_imp;
}

int main(void)
{
    l8icloud_test_SecItemAdd = stub_SecItemAdd;
    l8icloud_test_SecItemUpdate = stub_SecItemUpdate;

    const UInt8 token_bytes[] = "grandslam-token";
    CFDataRef token_data = CFDataCreate(kCFAllocatorDefault, token_bytes,
                                        sizeof(token_bytes) - 1);
    CFErrorRef sac_err = NULL;
    SecAccessControlRef sac = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        kSecAccessControlUserPresence,
        &sac_err);
    if (sac_err != NULL) {
        CFRelease(sac_err);
    }
    check("test setup created SecAccessControlRef", sac != NULL);
    if (sac == NULL) {
        CFRelease(token_data);
        return 1;
    }

    const void *akpu_keys[] = {
        kSecClass, kSecAttrService, kSecAttrAccessible, kSecValueData
    };
    const void *akpu_vals[] = {
        kSecClassGenericPassword, CFSTR("com.apple.gs.icloud.storage.buy"),
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, token_data
    };
    CFDictionaryRef akpu_dict = make_dict(akpu_keys, akpu_vals, 4);

    const void *cku_keys[] = {
        kSecClass, kSecAttrService, kSecAttrAccessible, kSecValueData
    };
    const void *cku_vals[] = {
        kSecClassGenericPassword, CFSTR("com.apple.gs.icloud.storage.buy"),
        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, token_data
    };
    CFDictionaryRef cku_dict = make_dict(cku_keys, cku_vals, 4);

    const void *aku_keys[] = {
        kSecClass, kSecAttrService, kSecAttrAccessible, kSecValueData
    };
    const void *aku_vals[] = {
        kSecClassGenericPassword, CFSTR("com.apple.gs.icloud.storage.buy"),
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly, token_data
    };
    CFDictionaryRef aku_dict = make_dict(aku_keys, aku_vals, 4);

    const void *ac_keys[] = {
        kSecClass, kSecAttrService, kSecAttrAccessControl, kSecValueData
    };
    const void *ac_vals[] = {
        kSecClassGenericPassword, CFSTR("com.apple.gs.icloud.storage.buy"),
        sac, token_data
    };
    CFDictionaryRef ac_dict = make_dict(ac_keys, ac_vals, 4);

    const void *ac_and_aku_keys[] = {
        kSecClass, kSecAttrService, kSecAttrAccessControl,
        kSecAttrAccessible, kSecValueData
    };
    const void *ac_and_aku_vals[] = {
        kSecClassGenericPassword, CFSTR("com.apple.gs.icloud.storage.buy"),
        sac, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, token_data
    };
    CFDictionaryRef ac_and_aku_dict =
        make_dict(ac_and_aku_keys, ac_and_aku_vals, 5);

    const void *plain_keys[] = { kSecClass, kSecAttrService, kSecValueData };
    const void *plain_vals[] = {
        kSecClassGenericPassword, CFSTR("com.apple.gs.icloud.storage.buy"),
        token_data
    };
    CFDictionaryRef plain_dict = make_dict(plain_keys, plain_vals, 3);

    /* 1. Marker absent -> stock pass-through (dict untouched). */
    clear_markers();
    l8icloud_test_progname = "akd";
    reset_stub(errSecAuthFailed);
    OSStatus rc = l8_SecItemAdd(akpu_dict, NULL);
    check("marker absent: SecItemAdd passes akpu dict untouched",
          rc == errSecAuthFailed && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == akpu_dict && g_stub.saw_accessible_is_akpu);

    reset_stub(errSecAuthFailed);
    rc = l8_SecItemUpdate(akpu_dict, ac_dict);
    check("marker absent: SecItemUpdate passes dicts untouched",
          rc == errSecAuthFailed && g_stub.update_calls == 1 &&
          g_stub.last_update_query == akpu_dict &&
          g_stub.last_update_attrs == ac_dict && g_stub.saw_has_access_control);

    /* 2. Non-target process -> stock pass-through even with valid marker. */
    create_marker(L8ICLOUD_MARKER_VARJB, 0600);
    l8icloud_test_progname = "SpringBoard";
    reset_stub(errSecSuccess);
    rc = l8_SecItemAdd(akpu_dict, NULL);
    check("non-target SpringBoard: SecItemAdd untouched",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == akpu_dict);

    l8icloud_test_progname = "securityd";
    reset_stub(errSecSuccess);
    rc = l8_SecItemAdd(ac_dict, NULL);
    check("non-target securityd: SecItemAdd untouched",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == ac_dict);

    reset_stub(errSecSuccess);
    rc = l8_SecItemUpdate(akpu_dict, ac_dict);
    check("non-target securityd: SecItemUpdate untouched",
          rc == errSecSuccess && g_stub.update_calls == 1 &&
          g_stub.last_update_query == akpu_dict &&
          g_stub.last_update_attrs == ac_dict);

    l8icloud_test_progname = NULL;
    reset_stub(errSecSuccess);
    rc = l8_SecItemAdd(akpu_dict, NULL);
    check("NULL progname: SecItemAdd untouched",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == akpu_dict);

    /* 3. Unsafe markers -> rejected, stock pass-through. */
    l8icloud_test_progname = "akd";
    create_marker(L8ICLOUD_MARKER_VARJB, 0666);
    reset_stub(errSecAuthFailed);
    rc = l8_SecItemAdd(akpu_dict, NULL);
    check("world-writable marker (0666) rejected: stock pass-through",
          rc == errSecAuthFailed && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == akpu_dict);

    create_marker(L8ICLOUD_MARKER_VARJB, 0620);
    reset_stub(errSecAuthFailed);
    rc = l8_SecItemAdd(akpu_dict, NULL);
    check("group-writable marker (0620) rejected: stock pass-through",
          rc == errSecAuthFailed && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == akpu_dict);

    create_marker(L8ICLOUD_MARKER_VARJB, 0602);
    reset_stub(errSecAuthFailed);
    rc = l8_SecItemAdd(akpu_dict, NULL);
    check("other-writable marker (0602) rejected: stock pass-through",
          rc == errSecAuthFailed && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == akpu_dict);

    clear_markers();
    mkdir(L8ICLOUD_MARKER_VARJB, 0700);
    reset_stub(errSecAuthFailed);
    rc = l8_SecItemAdd(akpu_dict, NULL);
    check("directory marker rejected: stock pass-through",
          rc == errSecAuthFailed && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == akpu_dict);
    rmdir(L8ICLOUD_MARKER_VARJB);

    create_marker(L8ICLOUD_MARKER_VARJB ".target", 0600);
    symlink(L8ICLOUD_MARKER_VARJB ".target", L8ICLOUD_MARKER_VARJB);
    reset_stub(errSecAuthFailed);
    rc = l8_SecItemAdd(akpu_dict, NULL);
    check("symlink marker rejected by lstat: stock pass-through",
          rc == errSecAuthFailed && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == akpu_dict);
    unlink(L8ICLOUD_MARKER_VARJB);
    unlink(L8ICLOUD_MARKER_VARJB ".target");

    /* 4. akd + valid marker + plain cku / aku / no-attr -> untouched. */
    create_marker(L8ICLOUD_MARKER_VARJB, 0600);
    l8icloud_test_progname = "akd";

    reset_stub(errSecSuccess);
    rc = l8_SecItemAdd(cku_dict, NULL);
    check("akd + valid marker + plain cku: untouched pointer",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == cku_dict && g_stub.saw_accessible_is_cku);

    reset_stub(errSecSuccess);
    rc = l8_SecItemAdd(aku_dict, NULL);
    check("akd + valid marker + aku: untouched pointer",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == aku_dict && !g_stub.saw_accessible_is_cku);

    reset_stub(errSecSuccess);
    rc = l8_SecItemAdd(plain_dict, NULL);
    check("akd + valid marker + no accessibility/AC: untouched",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == plain_dict);

    /* 5. akd + valid marker + akpu -> rewritten to cku, zero leaks. */
    CFIndex token_rc_before = CFGetRetainCount(token_data);
    CFIndex dict_rc_before = CFGetRetainCount(akpu_dict);
    reset_stub(errSecSuccess);
    CFTypeRef add_result = NULL;
    g_stub.stub_out_result = CFSTR("item-ref");
    rc = l8_SecItemAdd(akpu_dict, &add_result);
    CFIndex token_rc_after = CFGetRetainCount(token_data);
    CFIndex dict_rc_after = CFGetRetainCount(akpu_dict);
    bool orig_still_akpu = CFEqual(
        CFDictionaryGetValue(akpu_dict, kSecAttrAccessible),
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly);
    check("akd + valid marker + akpu: rewritten to cku",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs != akpu_dict &&
          !g_stub.saw_has_access_control && g_stub.saw_has_accessible &&
          g_stub.saw_accessible_is_cku && g_stub.saw_preserved_service &&
          g_stub.saw_preserved_data && g_stub.rewritten_copy_retain_count == 1 &&
          orig_still_akpu &&
          token_rc_before == token_rc_after && dict_rc_before == dict_rc_after &&
          add_result != NULL && CFEqual(add_result, CFSTR("item-ref")));
    if (add_result != NULL) {
        CFRelease(add_result);
    }

    /* Also test Objective-C NSDictionary toll-free bridged input. */
    @autoreleasepool {
        NSDictionary *objc_akpu = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: @"com.apple.gs.icloud.storage.buy",
            (__bridge id)kSecAttrAccessible:
                (__bridge id)kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            (__bridge id)kSecValueData: (__bridge NSData *)token_data,
        };
        reset_stub(errSecSuccess);
        rc = l8_SecItemAdd((__bridge CFDictionaryRef)objc_akpu, NULL);
        check("akd + NSDictionary akpu: rewritten to cku",
              rc == errSecSuccess && g_stub.add_calls == 1 &&
              g_stub.last_add_attrs != (__bridge CFDictionaryRef)objc_akpu &&
              !g_stub.saw_has_access_control && g_stub.saw_accessible_is_cku &&
              g_stub.saw_preserved_service && g_stub.saw_preserved_data);
    }

    /* Second marker (/usr/lib/.liter8-icloud) works when /var/jb marker absent. */
    clear_markers();
    create_marker(L8ICLOUD_MARKER_USRLIB, 0644);
    reset_stub(errSecSuccess);
    rc = l8_SecItemAdd(akpu_dict, NULL);
    check("akd + /usr/lib marker + akpu: rewritten to cku",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs != akpu_dict && g_stub.saw_accessible_is_cku);

    /* Removing marker immediately restores stock pass-through without restart. */
    clear_markers();
    reset_stub(errSecAuthFailed);
    rc = l8_SecItemAdd(akpu_dict, NULL);
    check("marker deleted: immediate stock pass-through without restart",
          rc == errSecAuthFailed && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == akpu_dict);

    /* 6. accountsd + valid marker + kSecAttrAccessControl -> AC removed, cku set. */
    create_marker(L8ICLOUD_MARKER_VARJB, 0600);
    l8icloud_test_progname = "accountsd";
    CFIndex sac_rc_before = CFGetRetainCount(sac);
    token_rc_before = CFGetRetainCount(token_data);
    reset_stub(errSecSuccess);
    rc = l8_SecItemAdd(ac_dict, NULL);
    CFIndex sac_rc_after = CFGetRetainCount(sac);
    token_rc_after = CFGetRetainCount(token_data);
    check("accountsd + kSecAttrAccessControl: AC removed, set to cku",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs != ac_dict &&
          !g_stub.saw_has_access_control && g_stub.saw_has_accessible &&
          g_stub.saw_accessible_is_cku && g_stub.saw_preserved_service &&
          g_stub.saw_preserved_data &&
          CFDictionaryContainsKey(ac_dict, kSecAttrAccessControl) &&
          sac_rc_before == sac_rc_after && token_rc_before == token_rc_after);

    reset_stub(errSecSuccess);
    rc = l8_SecItemAdd(ac_and_aku_dict, NULL);
    check("accountsd + AC + aku: AC removed and accessibility set to cku",
          rc == errSecSuccess && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs != ac_and_aku_dict &&
          !g_stub.saw_has_access_control && g_stub.saw_accessible_is_cku &&
          CFDictionaryContainsKey(ac_and_aku_dict, kSecAttrAccessControl));

    /* 7. SecItemUpdate with kSecAttrAccessControl in attributesToUpdate -> query untouched. */
    l8icloud_test_progname = "akd";
    reset_stub(errSecSuccess);
    rc = l8_SecItemUpdate(akpu_dict, ac_dict);
    check("SecItemUpdate(akd, AC in update): rewritten, query untouched",
          rc == errSecSuccess && g_stub.update_calls == 1 &&
          g_stub.last_update_query == akpu_dict &&
          CFEqual(CFDictionaryGetValue(g_stub.last_update_query,
                                       kSecAttrAccessible),
                  kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly) &&
          g_stub.last_update_attrs != ac_dict &&
          !g_stub.saw_has_access_control && g_stub.saw_has_accessible &&
          g_stub.saw_accessible_is_cku && g_stub.saw_preserved_data);

    l8icloud_test_progname = "accountsd";
    reset_stub(errSecSuccess);
    rc = l8_SecItemUpdate(plain_dict, akpu_dict);
    check("SecItemUpdate(accountsd, akpu in update): rewritten, query untouched",
          rc == errSecSuccess && g_stub.update_calls == 1 &&
          g_stub.last_update_query == plain_dict &&
          g_stub.last_update_attrs != akpu_dict &&
          !g_stub.saw_has_access_control && g_stub.saw_accessible_is_cku);

    reset_stub(errSecSuccess);
    rc = l8_SecItemUpdate(akpu_dict, cku_dict);
    check("SecItemUpdate(cku in update): both pointers untouched",
          rc == errSecSuccess && g_stub.update_calls == 1 &&
          g_stub.last_update_query == akpu_dict &&
          g_stub.last_update_attrs == cku_dict);

    /* 8. NULL dict and non-dictionary CF input -> safe pass-through. */
    l8icloud_test_progname = "akd";
    CFDictionaryRef null_dict = NULL;

    reset_stub(errSecParam);
    rc = l8_SecItemAdd(null_dict, NULL);
    check("SecItemAdd(NULL): safe pass-through",
          rc == errSecParam && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == NULL);

    reset_stub(errSecParam);
    rc = l8_SecItemUpdate(plain_dict, null_dict);
    check("SecItemUpdate(query, NULL): safe pass-through",
          rc == errSecParam && g_stub.update_calls == 1 &&
          g_stub.last_update_query == plain_dict &&
          g_stub.last_update_attrs == NULL);

    reset_stub(errSecParam);
    rc = l8_SecItemUpdate(null_dict, null_dict);
    check("SecItemUpdate(NULL, NULL): safe pass-through",
          rc == errSecParam && g_stub.update_calls == 1 &&
          g_stub.last_update_query == NULL &&
          g_stub.last_update_attrs == NULL);

    CFDictionaryRef non_dict = (CFDictionaryRef)CFSTR("not-a-dictionary");
    reset_stub(errSecParam);
    rc = l8_SecItemAdd(non_dict, NULL);
    check("SecItemAdd(non-dict CFType): safe pass-through",
          rc == errSecParam && g_stub.add_calls == 1 &&
          g_stub.last_add_attrs == non_dict);

    /* 9. ACDKeychainManager ObjC swizzle (ElleKit dlopen path). */
    check("ACDKeychainManager swizzle installs cleanly",
          l8icloud_install_acd_swizzle());
    check("ACDKeychainManager double-swizzle is idempotent",
          l8icloud_install_acd_swizzle());

    @autoreleasepool {
        id akpu_obj = (__bridge id)kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly;
        id cku_obj = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
        id aku_obj = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
        id err = nil;

        /* Active marker in accountsd: downgrades requiresTouchID and akpu -> cku. */
        create_marker(L8ICLOUD_MARKER_VARJB, 0600);
        l8icloud_test_progname = "accountsd";
        g_acd_calls = 0; g_acd_last_touchid = YES; g_acd_last_accessibility = nil;
        [ACDKeychainManager _setItem:@"tok" forServiceName:@"gs" username:@"u"
                         accessGroup:@"g" accessibility:akpu_obj syncable:YES
                     requiresTouchID:YES options:nil error:&err];
        check("ACDKeychainManager(accountsd, active): downgrades touchID + akpu -> cku",
              g_acd_calls == 1 && g_acd_last_syncable == YES &&
              g_acd_last_touchid == NO && g_acd_last_accessibility == cku_obj);

        /* Active marker with non-akpu accessibility and requiresTouchID=NO: untouched. */
        g_acd_calls = 0; g_acd_last_touchid = YES; g_acd_last_accessibility = nil;
        [ACDKeychainManager _setItem:@"tok" forServiceName:@"gs" username:@"u"
                         accessGroup:@"g" accessibility:aku_obj syncable:NO
                     requiresTouchID:NO options:nil error:&err];
        check("ACDKeychainManager(accountsd, active, aku): preserved untouched",
              g_acd_calls == 1 && g_acd_last_syncable == NO &&
              g_acd_last_touchid == NO && g_acd_last_accessibility == aku_obj);

        /* Non-target process: untouched. */
        l8icloud_test_progname = "SpringBoard";
        g_acd_calls = 0; g_acd_last_touchid = NO; g_acd_last_accessibility = nil;
        [ACDKeychainManager _setItem:@"tok" forServiceName:@"gs" username:@"u"
                         accessGroup:@"g" accessibility:akpu_obj syncable:YES
                     requiresTouchID:YES options:nil error:&err];
        check("ACDKeychainManager(non-target): untouched",
              g_acd_calls == 1 && g_acd_last_touchid == YES &&
              g_acd_last_accessibility == akpu_obj);

        /* Marker deleted: immediate stock pass-through. */
        clear_markers();
        l8icloud_test_progname = "accountsd";
        g_acd_calls = 0; g_acd_last_touchid = NO; g_acd_last_accessibility = nil;
        [ACDKeychainManager _setItem:@"tok" forServiceName:@"gs" username:@"u"
                         accessGroup:@"g" accessibility:akpu_obj syncable:YES
                     requiresTouchID:YES options:nil error:&err];
        check("ACDKeychainManager(marker deleted): immediate stock pass-through",
              g_acd_calls == 1 && g_acd_last_touchid == YES &&
              g_acd_last_accessibility == akpu_obj);
    }

    /* 10. Negative ObjC type-encoding checks for ACDKeychainManager swizzle. */
    check("rejects non-void return type (B)",
          test_bad_acd_encoding("BadRetBoolACD", "B@:@@@@@BB@^@"));
    check("rejects non-void return type (@)",
          test_bad_acd_encoding("BadRetObjACD", "@@:@@@@@BB@^@"));
    check("rejects bad arg 2 object type (q)",
          test_bad_acd_encoding("BadArg2ACD", "v@:q@@@@BB@^@"));
    check("rejects bad arg 3 object type (@?)",
          test_bad_acd_encoding("BadArg3BlockACD", "v@:@?@@@BB@^@"));
    check("rejects bad arg 4 object type (q)",
          test_bad_acd_encoding("BadArg4ACD", "v@:@@q@@BB@^@"));
    check("rejects bad arg 5 object type (q)",
          test_bad_acd_encoding("BadArg5ACD", "v@:@@@q@BB@^@"));
    check("rejects bad arg 6 object type (q)",
          test_bad_acd_encoding("BadArg6ACD", "v@:@@@@qBB@^@"));
    check("rejects bad arg 7 BOOL type (@)",
          test_bad_acd_encoding("BadArg7ObjACD", "v@:@@@@@@B@^@"));
    check("rejects bad arg 8 BOOL type (q)",
          test_bad_acd_encoding("BadArg8IntACD", "v@:@@@@@Bq@^@"));
    check("rejects bad arg 9 object type (q)",
          test_bad_acd_encoding("BadArg9ACD", "v@:@@@@@BBq^@"));
    check("rejects bad arg 10 error out-param (^v)",
          test_bad_acd_encoding("BadArg10VoidPtrACD", "v@:@@@@@BB@^v"));
    check("rejects bad arg 10 error out-param (@)",
          test_bad_acd_encoding("BadArg10ObjACD", "v@:@@@@@BB@@"));
    check("rejects wrong arity (10 args)",
          test_bad_acd_encoding("BadArity10ACD", "v@:@@@@@BB@"));
    check("rejects wrong arity (12 args)",
          test_bad_acd_encoding("BadArity12ACD", "v@:@@@@@BB@^@@"));

    /* Verify 'c' BOOL encoding is also accepted. */
    {
        Class cls = objc_allocateClassPair([NSObject class], "GoodCharBoolACD", 0);
        SEL sel = sel_registerName(
            "_setItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:options:error:");
        class_addMethod(object_getClass((id)cls), sel, (IMP)dummy_acd_imp,
                        "v@:@@@@@cc@^@");
        objc_registerClassPair(cls);
        Method m = class_getClassMethod(cls, sel);
        check("accepts valid 'c' BOOL encoding",
              l8icloud_acd_method_matches(m));
    }

    clear_markers();
    CFRelease(plain_dict);
    CFRelease(ac_and_aku_dict);
    CFRelease(ac_dict);
    CFRelease(aku_dict);
    CFRelease(cku_dict);
    CFRelease(akpu_dict);
    CFRelease(sac);
    CFRelease(token_data);

    if (g_failures != 0) {
        printf("\nFAIL: %d l8icloud host test(s) failed\n", g_failures);
        return 1;
    }
    printf("\nPASS: all l8icloud host tests passed\n");
    return 0;
}
EOF

xcrun clang -arch "$(uname -m)" \
    -Wall -Wextra -Werror \
    -I"$BASE" \
    -DLITER8_ICLOUD_TEST \
    -DL8ICLOUD_MARKER_VARJB="\"$VARJB_MARKER\"" \
    -DL8ICLOUD_MARKER_USRLIB="\"$USRLIB_MARKER\"" \
    -framework CoreFoundation \
    -framework Foundation \
    -framework Security \
    "$TEST_SRC" -o "$TEST_BIN"

"$TEST_BIN"

BAD_ACD_SRC="$SANDBOX/bad_acd_test.m"
BAD_ACD_BIN="$SANDBOX/l8icloud-bad-acd-test"
cat > "$BAD_ACD_SRC" <<'EOF'
#import <Foundation/Foundation.h>
#include "l8icloud.m"

static int g_bad_calls = 0;

@interface ACDKeychainManager : NSObject
+ (BOOL)_setItem:(id)item
  forServiceName:(id)serviceName
        username:(id)username
     accessGroup:(id)accessGroup
   accessibility:(id)accessibility
        syncable:(BOOL)syncable
 requiresTouchID:(BOOL)requiresTouchID
         options:(id)options
           error:(id *)error;
@end

@implementation ACDKeychainManager
+ (BOOL)_setItem:(id)item
  forServiceName:(id)serviceName
        username:(id)username
     accessGroup:(id)accessGroup
   accessibility:(id)accessibility
        syncable:(BOOL)syncable
 requiresTouchID:(BOOL)requiresTouchID
         options:(id)options
           error:(id *)error
{
    (void)item; (void)serviceName; (void)username; (void)accessGroup;
    (void)accessibility; (void)syncable; (void)requiresTouchID;
    (void)options; (void)error;
    g_bad_calls++;
    return YES;
}
@end

static OSStatus bad_stub_add(CFDictionaryRef a, CFTypeRef *r) { (void)a; (void)r; return errSecSuccess; }
static OSStatus bad_stub_upd(CFDictionaryRef q, CFDictionaryRef a) { (void)q; (void)a; return errSecSuccess; }

int main(void)
{
    l8icloud_test_SecItemAdd = bad_stub_add;
    l8icloud_test_SecItemUpdate = bad_stub_upd;
    (void)l8_SecItemAdd(NULL, NULL);
    (void)l8_SecItemUpdate(NULL, NULL);
    if (l8icloud_install_acd_swizzle()) {
        fprintf(stderr, "FAIL: mismatched ACDKeychainManager return type was swizzled\n");
        return 1;
    }
    if (g_orig_acd_set_item != NULL) {
        fprintf(stderr, "FAIL: g_orig_acd_set_item unexpectedly populated\n");
        return 1;
    }
    id err = nil;
    BOOL ok = [ACDKeychainManager _setItem:@"tok" forServiceName:@"gs" username:@"u"
                               accessGroup:@"g" accessibility:nil syncable:YES
                           requiresTouchID:YES options:nil error:&err];
    if (!ok || g_bad_calls != 1) {
        fprintf(stderr, "FAIL: unswizzled method did not run intact\n");
        return 1;
    }
    printf("PASS: l8icloud_install_acd_swizzle rejects mismatched ACDKeychainManager\n");
    return 0;
}
EOF

xcrun clang -arch "$(uname -m)" \
    -Wall -Wextra -Werror \
    -I"$BASE" \
    -DLITER8_ICLOUD_TEST \
    -DL8ICLOUD_MARKER_VARJB="\"$VARJB_MARKER\"" \
    -DL8ICLOUD_MARKER_USRLIB="\"$USRLIB_MARKER\"" \
    -framework CoreFoundation \
    -framework Foundation \
    -framework Security \
    "$BAD_ACD_SRC" -o "$BAD_ACD_BIN"

"$BAD_ACD_BIN"
