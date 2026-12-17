/*
 * Host self-test suite for device/filesfix/l8files.m.
 * Compiled with -DLITER8_FILES_TEST -fno-objc-arc -Wall -Wextra -Werror.
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define L8_FILES_ATTRS_CLASS   "L8TestPersonaAttributes"
#define L8_FILES_PERSONA_CLASS "L8TestPersona"
#define L8_FILES_MANAGER_CLASS "L8TestUserManager"
#define L8_FILES_URL_CLASS     "L8TestURL"

#include "l8files.m"

static int gFailures = 0;

static void check(const char *name, bool cond) {
    printf("%-68s %s\n", name, cond ? "ok" : "FAIL");
    if (!cond) {
        gFailures++;
    }
}

/* ------------------------------------------------------------------ */
/* Mutable mock state for stand-in UserManagement / FileProvider      */
/* ------------------------------------------------------------------ */

static id gStubGenuineType0Attrs = nil;
static id gStubOtherTypeAttrs = nil;
static NSError *gStubAttrsError = nil;
static BOOL gStubAttrsSawNullError = NO;
static int gStubAttrsCalls = 0;
static int gStubAttrsErrCalls = 0;

static id gStubCurrentPersona = nil;
static BOOL gStubPersonaTriggerReentrancy = NO;

static NSURL *gStubFpSharedDir = nil;
static NSURL *gStubFpHomeDir = nil;
static int gStubFpSharedCalls = 0;
static int gStubFpHomeCalls = 0;

static char gSandboxDir[PATH_MAX];
static char gMarkerPath[PATH_MAX];
static char gMarkerTargetPath[PATH_MAX];

static void clear_marker_path(void) {
    unlink(gMarkerPath);
    rmdir(gMarkerPath);
    unlink(gMarkerTargetPath);
}

static void create_regular_marker(mode_t mode) {
    clear_marker_path();
    FILE *fp = fopen(gMarkerPath, "w");
    if (fp == NULL) {
        perror("fopen marker");
        exit(1);
    }
    fclose(fp);
    if (chmod(gMarkerPath, mode) != 0) {
        perror("chmod marker");
        exit(1);
    }
}

/* ------------------------------------------------------------------ */
/* Stand-in ObjC classes                                              */
/* ------------------------------------------------------------------ */

@interface L8TestPersonaAttributes : NSObject
@property (copy, nonatomic) NSString *userPersonaUniqueString;
@property (assign, nonatomic) NSUInteger userPersonaType;
@property (assign, nonatomic) BOOL isPersonalPersona;
@property (retain, nonatomic) NSURL *personaLayoutPathURL;
+ (instancetype)personaAttributesForPersonaType:(NSUInteger)type;
+ (instancetype)personaAttributesForPersonaType:(NSUInteger)type withError:(NSError **)error;
@end

@implementation L8TestPersonaAttributes
- (void)dealloc {
    [_userPersonaUniqueString release];
    [_personaLayoutPathURL release];
    [super dealloc];
}
+ (instancetype)personaAttributesForPersonaType:(NSUInteger)type {
    gStubAttrsCalls++;
    if (type == 0) {
        return gStubGenuineType0Attrs;
    }
    return gStubOtherTypeAttrs;
}
+ (instancetype)personaAttributesForPersonaType:(NSUInteger)type withError:(NSError **)error {
    gStubAttrsErrCalls++;
    gStubAttrsSawNullError = (error == NULL);
    if (type == 0 && gStubGenuineType0Attrs != nil) {
        if (error != NULL) {
            *error = nil;
        }
        return gStubGenuineType0Attrs;
    }
    if (type != 0 && gStubOtherTypeAttrs != nil) {
        if (error != NULL) {
            *error = nil;
        }
        return gStubOtherTypeAttrs;
    }
    if (error != NULL) {
        *error = gStubAttrsError != nil
                     ? gStubAttrsError
                     : [NSError errorWithDomain:@"L8TestUM" code:42 userInfo:nil];
    }
    return nil;
}
@end

@interface L8TestPersona : NSObject
@property (copy, nonatomic) NSString *userPersonaUniqueString;
@property (assign, nonatomic) BOOL stubIsPersonal;
@property (assign, nonatomic) BOOL isEnterprisePersona;
@property (assign, nonatomic) BOOL isGuestPersona;
@property (assign, nonatomic) BOOL isSystemPersona;
@property (assign, nonatomic) BOOL isDataSeparatedPersona;
- (BOOL)isPersonalPersona;
@end

@implementation L8TestPersona
- (void)dealloc {
    [_userPersonaUniqueString release];
    [super dealloc];
}
- (BOOL)isPersonalPersona {
    return _stubIsPersonal;
}
@end

/* Minimal persona that implements ONLY isPersonalPersona (no enterprise/guest/system methods) */
@interface L8TestMinimalPersona : NSObject
@property (assign, nonatomic) BOOL stubIsPersonal;
- (BOOL)isPersonalPersona;
@end

@implementation L8TestMinimalPersona
- (BOOL)isPersonalPersona {
    return _stubIsPersonal;
}
@end

@interface L8TestUserManager : NSObject
+ (instancetype)sharedManager;
- (id)currentPersona;
@end

@implementation L8TestUserManager
+ (instancetype)sharedManager {
    static L8TestUserManager *s = nil;
    if (s == nil) {
        s = [L8TestUserManager new];
    }
    return s;
}
- (id)currentPersona {
    if (gStubPersonaTriggerReentrancy) {
        /* Calling back into personaAttributesForPersonaType:0 must not recurse infinitely */
        (void)[L8TestPersonaAttributes personaAttributesForPersonaType:0];
    }
    return gStubCurrentPersona;
}
@end

@interface L8TestURL : NSObject
+ (NSURL *)fp_personaSharedDirectory;
+ (NSURL *)fp_homeDirectory;
@end

@implementation L8TestURL
+ (NSURL *)fp_personaSharedDirectory {
    gStubFpSharedCalls++;
    return gStubFpSharedDir;
}
+ (NSURL *)fp_homeDirectory {
    gStubFpHomeCalls++;
    return gStubFpHomeDir;
}
@end

/* ------------------------------------------------------------------ */
/* Helpers for dynamic class encoding / deferred-load tests           */
/* ------------------------------------------------------------------ */

static id dyn_attrs_noop(id self, SEL _cmd, unsigned long long type) {
    (void)self; (void)_cmd; (void)type;
    return nil;
}
static id dyn_attrs_q(id self, SEL _cmd, long long type) {
    (void)self; (void)_cmd; (void)type;
    return nil;
}
static id dyn_attrs_I(id self, SEL _cmd, unsigned int type) {
    (void)self; (void)_cmd; (void)type;
    return nil;
}
static id dyn_attrs_i(id self, SEL _cmd, int type) {
    (void)self; (void)_cmd; (void)type;
    return nil;
}
static id dyn_attrs_err_q(id self, SEL _cmd, long long type, NSError **err) {
    (void)self; (void)_cmd; (void)type;
    if (err) *err = [NSError errorWithDomain:@"Dyn" code:7 userInfo:nil];
    return nil;
}
static id dyn_attrs_err_I(id self, SEL _cmd, unsigned int type, NSError **err) {
    (void)self; (void)_cmd; (void)type;
    if (err) *err = [NSError errorWithDomain:@"Dyn" code:8 userInfo:nil];
    return nil;
}
static id dyn_attrs_err_i(id self, SEL _cmd, int type, NSError **err) {
    (void)self; (void)_cmd; (void)type;
    if (err) *err = [NSError errorWithDomain:@"Dyn" code:9 userInfo:nil];
    return nil;
}
static signed char dyn_is_personal_c(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return 0;
}
static void dyn_void_stub(id self, SEL _cmd) {
    (void)self; (void)_cmd;
}
static id dyn_url_nil(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return nil;
}

static Class make_dyn_class(const char *name) {
    Class cls = objc_allocateClassPair([NSObject class], name, 0);
    objc_registerClassPair(cls);
    return cls;
}

static IMP class_method_imp(Class cls, const char *selName) {
    Method m = class_getClassMethod(cls, sel_registerName(selName));
    return m != NULL ? method_getImplementation(m) : NULL;
}

static IMP instance_method_imp(Class cls, const char *selName) {
    Method m = class_getInstanceMethod(cls, sel_registerName(selName));
    return m != NULL ? method_getImplementation(m) : NULL;
}

/* ------------------------------------------------------------------ */
/* Test phases                                                        */
/* ------------------------------------------------------------------ */

static void test_process_allowlist(void) {
    IMP origA = class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:");
    IMP origAE = class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:withError:");
    IMP origP = instance_method_imp([L8TestPersona class], "isPersonalPersona");
    IMP origS = class_method_imp([L8TestURL class], "fp_personaSharedDirectory");
    IMP origH = class_method_imp([L8TestURL class], "fp_homeDirectory");

    /* Unset -> host binary progname (not in allowlist) */
    unsetenv("L8_FILES_TEST_PROGNAME");
    check("process: default host progname rejected without swizzle",
          !l8files_install_if_ready() &&
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:") == origA &&
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:withError:") == origAE &&
          instance_method_imp([L8TestPersona class], "isPersonalPersona") == origP &&
          class_method_imp([L8TestURL class], "fp_personaSharedDirectory") == origS &&
          class_method_imp([L8TestURL class], "fp_homeDirectory") == origH);

    const char *disallowed[] = {"SpringBoard", "installd", "usermanagerd", "containermanagerd"};
    for (size_t i = 0; i < sizeof(disallowed) / sizeof(disallowed[0]); i++) {
        setenv("L8_FILES_TEST_PROGNAME", disallowed[i], 1);
        check(disallowed[i],
              !l8files_is_allowed_process() &&
              !l8files_install_if_ready() &&
              class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:") == origA &&
              class_method_imp([L8TestURL class], "fp_personaSharedDirectory") == origS);
    }

    const char *allowed[] = {
        "fileproviderd",
        "LocalStorageFileProvider",
        "Files",
        "Downloads",
        "MobileSafari",
    };
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
        setenv("L8_FILES_TEST_PROGNAME", allowed[i], 1);
        check(allowed[i], l8files_is_allowed_process());
    }

    l8files_reset_for_test();
}

static void test_genuine_personal_persona_passthrough(void) {
    setenv("L8_FILES_TEST_PROGNAME", "fileproviderd", 1);
    create_regular_marker(0600);

    L8TestPersonaAttributes *realAttrs = [L8TestPersonaAttributes new];
    realAttrs.userPersonaUniqueString = @"REAL-PERSONAL-UUID-1234";
    realAttrs.userPersonaType = 0;
    realAttrs.isPersonalPersona = YES;
    gStubGenuineType0Attrs = realAttrs;

    IMP origA = class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:");
    IMP origAE = class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:withError:");
    IMP origP = instance_method_imp([L8TestPersona class], "isPersonalPersona");
    IMP origS = class_method_imp([L8TestURL class], "fp_personaSharedDirectory");
    IMP origH = class_method_imp([L8TestURL class], "fp_homeDirectory");

    BOOL ready = l8files_install_if_ready();
    check("genuine personal persona: install_if_ready returns YES", ready);
    check("genuine personal persona: zero swizzling performed",
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:") == origA &&
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:withError:") == origAE &&
          instance_method_imp([L8TestPersona class], "isPersonalPersona") == origP &&
          class_method_imp([L8TestURL class], "fp_personaSharedDirectory") == origS &&
          class_method_imp([L8TestURL class], "fp_homeDirectory") == origH);

    NSError *err = [NSError errorWithDomain:@"Stale" code:1 userInfo:nil];
    L8TestPersonaAttributes *got = [L8TestPersonaAttributes personaAttributesForPersonaType:0 withError:&err];
    check("genuine personal persona: stock result returned untouched",
          got == realAttrs && err == nil);

    /* Non-nil genuine object with EMPTY userPersonaUniqueString must NOT block swizzling */
    l8files_reset_for_test();
    L8TestPersonaAttributes *emptyUniqueAttrs = [L8TestPersonaAttributes new];
    emptyUniqueAttrs.userPersonaUniqueString = @"";
    gStubGenuineType0Attrs = emptyUniqueAttrs;
    ready = l8files_install_if_ready();
    check("empty unique string does NOT count as genuine personal persona",
          ready &&
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:") != origA &&
          class_method_imp([L8TestURL class], "fp_personaSharedDirectory") != origS);

    [emptyUniqueAttrs release];
    [realAttrs release];
    gStubGenuineType0Attrs = nil;
    l8files_reset_for_test();
}

static void test_marker_and_hooks_when_missing_personal(void) {
    setenv("L8_FILES_TEST_PROGNAME", "fileproviderd", 1);
    setenv("L8_FILES_TEST_EUID", "501", 1);
    setenv("L8_FILES_FALLBACK_HOME", "/tmp/l8-mobile-home", 1);
    gStubGenuineType0Attrs = nil;
    gStubOtherTypeAttrs = nil;
    gStubCurrentPersona = nil;
    gStubFpSharedDir = nil;
    gStubFpHomeDir = nil;
    clear_marker_path();

    IMP origA = class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:");
    IMP origAE = class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:withError:");
    IMP origP = instance_method_imp([L8TestPersona class], "isPersonalPersona");
    IMP origS = class_method_imp([L8TestURL class], "fp_personaSharedDirectory");
    IMP origH = class_method_imp([L8TestURL class], "fp_homeDirectory");

    check("missing personal: install_if_ready swizzles all 5 methods",
          l8files_install_if_ready() &&
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:") != origA &&
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:withError:") != origAE &&
          instance_method_imp([L8TestPersona class], "isPersonalPersona") != origP &&
          class_method_imp([L8TestURL class], "fp_personaSharedDirectory") != origS &&
          class_method_imp([L8TestURL class], "fp_homeDirectory") != origH);

    /* Idempotent repeat install call */
    check("repeat install_if_ready is idempotent", l8files_install_if_ready());

    L8TestPersona *defPersona = [L8TestPersona new];
    defPersona.userPersonaUniqueString = @"DEFAULT-199-UUID-ABCD";
    defPersona.stubIsPersonal = NO;
    gStubCurrentPersona = defPersona;

    /* 1. Marker absent -> 100% stock pass-through */
    NSError *err = nil;
    gStubAttrsSawNullError = NO;
    check("marker absent: personaAttributesForPersonaType:0 passes through nil",
          [L8TestPersonaAttributes personaAttributesForPersonaType:0] == nil);
    check("marker absent: personaAttributesForPersonaType:0 withError: passes through nil & err",
          [L8TestPersonaAttributes personaAttributesForPersonaType:0 withError:&err] == nil &&
          err != nil && err.code == 42);
    check("marker absent: NULL error pointer preserved to original IMP",
          [L8TestPersonaAttributes personaAttributesForPersonaType:0 withError:NULL] == nil &&
          gStubAttrsSawNullError);
    check("marker absent: isPersonalPersona passes through NO",
          ![defPersona isPersonalPersona]);
    check("marker absent: fp_personaSharedDirectory passes through nil",
          [L8TestURL fp_personaSharedDirectory] == nil);
    check("marker absent: fp_homeDirectory passes through nil",
          [L8TestURL fp_homeDirectory] == nil);

    /* 2. Marker symlink -> rejected */
    FILE *tfp = fopen(gMarkerTargetPath, "w");
    if (tfp != NULL) fclose(tfp);
    chmod(gMarkerTargetPath, 0600);
    if (symlink(gMarkerTargetPath, gMarkerPath) != 0) {
        perror("symlink");
        exit(1);
    }
    check("marker symlink: rejected -> stock pass-through",
          !l8files_marker_enabled() &&
          [L8TestPersonaAttributes personaAttributesForPersonaType:0] == nil &&
          ![defPersona isPersonalPersona] &&
          [L8TestURL fp_personaSharedDirectory] == nil);
    clear_marker_path();

    /* 3. Marker directory -> rejected */
    mkdir(gMarkerPath, 0700);
    check("marker directory: rejected -> stock pass-through",
          !l8files_marker_enabled() &&
          [L8TestPersonaAttributes personaAttributesForPersonaType:0] == nil);
    clear_marker_path();

    /* 4. Marker world-writable & group-writable -> rejected */
    create_regular_marker(0602);
    check("marker world-writable (0602): rejected -> stock pass-through",
          !l8files_marker_enabled() &&
          [L8TestPersonaAttributes personaAttributesForPersonaType:0] == nil &&
          [L8TestURL fp_homeDirectory] == nil);
    create_regular_marker(0620);
    check("marker group-writable (0620): rejected -> stock pass-through",
          !l8files_marker_enabled() &&
          [L8TestPersonaAttributes personaAttributesForPersonaType:0] == nil);

    /* 5. Valid marker (0600) -> synthesized fallback active */
    create_regular_marker(0600);
    check("marker regular 0600: enabled", l8files_marker_enabled());

    L8TestPersonaAttributes *synth = [L8TestPersonaAttributes personaAttributesForPersonaType:0];
    check("synth personaAttributesForPersonaType:0 non-nil & matching unique string",
          synth != nil &&
          [synth.userPersonaUniqueString isEqualToString:@"DEFAULT-199-UUID-ABCD"] &&
          synth.userPersonaType == 0 &&
          synth.isPersonalPersona == YES &&
          [synth.personaLayoutPathURL.path isEqualToString:@"/tmp/l8-mobile-home"]);

    err = [NSError errorWithDomain:@"StaleErr" code:999 userInfo:nil];
    L8TestPersonaAttributes *synthErr =
        [L8TestPersonaAttributes personaAttributesForPersonaType:0 withError:&err];
    check("synth withError: returns attrs matching currentPersona & clears *error=nil",
          synthErr != nil &&
          err == nil &&
          [synthErr.userPersonaUniqueString isEqualToString:@"DEFAULT-199-UUID-ABCD"] &&
          synthErr.userPersonaType == 0 &&
          synthErr.isPersonalPersona == YES);

    check("synth withError:NULL succeeds safely",
          [L8TestPersonaAttributes personaAttributesForPersonaType:0 withError:NULL] != nil);

    /* Fallback UUID when currentPersona is nil or has empty unique string */
    gStubCurrentPersona = nil;
    L8TestPersonaAttributes *synthNoCur = [L8TestPersonaAttributes personaAttributesForPersonaType:0];
    check("synth with nil currentPersona falls back to FEEDEEEE-...",
          synthNoCur != nil &&
          [synthNoCur.userPersonaUniqueString isEqualToString:@"FEEDEEEE-DDDD-CCCC-BBBB-550000000000"]);

    L8TestPersona *emptyStrPersona = [L8TestPersona new];
    emptyStrPersona.userPersonaUniqueString = @"";
    gStubCurrentPersona = emptyStrPersona;
    L8TestPersonaAttributes *synthEmptyStr = [L8TestPersonaAttributes personaAttributesForPersonaType:0];
    check("synth with empty currentPersona unique string falls back to FEEDEEEE-...",
          synthEmptyStr != nil &&
          [synthEmptyStr.userPersonaUniqueString isEqualToString:@"FEEDEEEE-DDDD-CCCC-BBBB-550000000000"]);
    [emptyStrPersona release];

    /* Re-entrancy guard test */
    gStubCurrentPersona = defPersona;
    gStubPersonaTriggerReentrancy = YES;
    L8TestPersonaAttributes *synthReentrant = [L8TestPersonaAttributes personaAttributesForPersonaType:0];
    check("re-entrant currentPersona call does not infinite-loop",
          synthReentrant != nil &&
          [synthReentrant.userPersonaUniqueString isEqualToString:@"DEFAULT-199-UUID-ABCD"]);
    gStubPersonaTriggerReentrancy = NO;

    /* type != 0 passes through untouched */
    err = nil;
    check("type != 0 (3) passes through nil",
          [L8TestPersonaAttributes personaAttributesForPersonaType:3] == nil);
    check("type != 0 (5) withError: passes through nil and original error",
          [L8TestPersonaAttributes personaAttributesForPersonaType:5 withError:&err] == nil &&
          err != nil && err.code == 42);

    L8TestPersonaAttributes *type5Attrs = [L8TestPersonaAttributes new];
    type5Attrs.userPersonaUniqueString = @"TYPE5-ORIG";
    gStubOtherTypeAttrs = type5Attrs;
    err = [NSError errorWithDomain:@"Stale" code:1 userInfo:nil];
    check("type != 0 non-nil original passes through untouched",
          [L8TestPersonaAttributes personaAttributesForPersonaType:5] == type5Attrs &&
          [L8TestPersonaAttributes personaAttributesForPersonaType:5 withError:&err] == type5Attrs &&
          err == nil);
    gStubOtherTypeAttrs = nil;
    [type5Attrs release];

    /* type == 0 non-nil original passes through untouched */
    L8TestPersonaAttributes *orig0 = [L8TestPersonaAttributes new];
    orig0.userPersonaUniqueString = @"ORIG-ZERO";
    gStubGenuineType0Attrs = orig0;
    check("type == 0 non-nil original passes through untouched",
          [L8TestPersonaAttributes personaAttributesForPersonaType:0] == orig0 &&
          [L8TestPersonaAttributes personaAttributesForPersonaType:0 withError:&err] == orig0);
    gStubGenuineType0Attrs = nil;
    [orig0 release];

    /* isPersonalPersona tests */
    check("isPersonalPersona returns YES for default non-enterprise/guest/system persona",
          [defPersona isPersonalPersona] == YES);

    defPersona.stubIsPersonal = YES;
    defPersona.isEnterprisePersona = YES; /* orig YES must pass through YES */
    check("isPersonalPersona returns YES when original returns YES",
          [defPersona isPersonalPersona] == YES);

    defPersona.stubIsPersonal = NO;
    defPersona.isEnterprisePersona = YES;
    check("isPersonalPersona returns NO for enterprise persona",
          [defPersona isPersonalPersona] == NO);

    defPersona.isEnterprisePersona = NO;
    defPersona.isGuestPersona = YES;
    check("isPersonalPersona returns NO for guest persona",
          [defPersona isPersonalPersona] == NO);

    defPersona.isGuestPersona = NO;
    defPersona.isSystemPersona = YES;
    check("isPersonalPersona returns NO for system persona",
          [defPersona isPersonalPersona] == NO);
    defPersona.isSystemPersona = NO;

    /* fp_personaSharedDirectory & fp_homeDirectory tests */
    NSURL *sharedFallback = [L8TestURL fp_personaSharedDirectory];
    NSURL *homeFallback = [L8TestURL fp_homeDirectory];
    check("fp_personaSharedDirectory returns fallback URL when orig is nil",
          sharedFallback != nil && [sharedFallback.path isEqualToString:@"/tmp/l8-mobile-home"]);
    check("fp_homeDirectory returns fallback URL when orig is nil",
          homeFallback != nil && [homeFallback.path isEqualToString:@"/tmp/l8-mobile-home"]);

    /* Default fallback home (@"/private/var/mobile") when env unset */
    unsetenv("L8_FILES_FALLBACK_HOME");
    NSURL *defaultShared = [L8TestURL fp_personaSharedDirectory];
    NSURL *defaultHome = [L8TestURL fp_homeDirectory];
    check("default fallback home is /private/var/mobile",
          defaultShared != nil && [defaultShared.path isEqualToString:@"/private/var/mobile"] &&
          defaultHome != nil && [defaultHome.path isEqualToString:@"/private/var/mobile"]);
    setenv("L8_FILES_FALLBACK_HOME", "/tmp/l8-mobile-home", 1);

    /* Non-nil original passes through untouched */
    NSURL *realShared = [NSURL fileURLWithPath:@"/tmp/real-shared" isDirectory:YES];
    NSURL *realHome = [NSURL fileURLWithPath:@"/tmp/real-home" isDirectory:YES];
    gStubFpSharedDir = realShared;
    gStubFpHomeDir = realHome;
    check("fp_* pass through non-nil original URL untouched",
          [L8TestURL fp_personaSharedDirectory] == realShared &&
          [L8TestURL fp_homeDirectory] == realHome);
    gStubFpSharedDir = nil;
    gStubFpHomeDir = nil;

    /* Enterprise / data-separated persona blocks URL fallback */
    defPersona.isEnterprisePersona = YES;
    check("fp_* return nil for enterprise persona",
          [L8TestURL fp_personaSharedDirectory] == nil &&
          [L8TestURL fp_homeDirectory] == nil);
    defPersona.isEnterprisePersona = NO;

    defPersona.isDataSeparatedPersona = YES;
    check("fp_* return nil for data-separated persona",
          [L8TestURL fp_personaSharedDirectory] == nil &&
          [L8TestURL fp_homeDirectory] == nil);
    defPersona.isDataSeparatedPersona = NO;

    /* euid == 0 blocks URL fallback */
    setenv("L8_FILES_TEST_EUID", "0", 1);
    check("fp_* return nil when euid == 0",
          [L8TestURL fp_personaSharedDirectory] == nil &&
          [L8TestURL fp_homeDirectory] == nil);
    setenv("L8_FILES_TEST_EUID", "501", 1);

    /* nil currentPersona is not enterprise/data-separated -> safe fallback */
    gStubCurrentPersona = nil;
    check("fp_* return fallback when currentPersona is nil and euid != 0",
          [L8TestURL fp_personaSharedDirectory] != nil &&
          [L8TestURL fp_homeDirectory] != nil);

    /* Runtime process disallow passes through even while hooked & marker armed */
    setenv("L8_FILES_TEST_PROGNAME", "SpringBoard", 1);
    check("disallowed progname at runtime passes through stock",
          [L8TestPersonaAttributes personaAttributesForPersonaType:0] == nil &&
          ![defPersona isPersonalPersona] &&
          [L8TestURL fp_personaSharedDirectory] == nil);
    setenv("L8_FILES_TEST_PROGNAME", "LocalStorageFileProvider", 1);
    check("other allowed progname (LocalStorageFileProvider) activates",
          [L8TestURL fp_personaSharedDirectory] != nil);

    /* Removing marker at runtime immediately restores stock pass-through */
    clear_marker_path();
    check("removing marker immediately restores stock pass-through",
          [L8TestPersonaAttributes personaAttributesForPersonaType:0] == nil &&
          ![defPersona isPersonalPersona] &&
          [L8TestURL fp_personaSharedDirectory] == nil &&
          [L8TestURL fp_homeDirectory] == nil);

    [defPersona release];
    gStubCurrentPersona = nil;
    l8files_reset_for_test();
}

static void test_encoding_rejections_and_variants(void) {
    setenv("L8_FILES_TEST_PROGNAME", "fileproviderd", 1);
    create_regular_marker(0600);

    /* 1. Mismatched personaAttributesForPersonaType: encodings */
    const char *badAttrsEncodings[] = {"@@:", "@@:Q@", "v@:Q", "Q@:Q", "@@:@"};
    for (size_t i = 0; i < sizeof(badAttrsEncodings) / sizeof(badAttrsEncodings[0]); i++) {
        char cname[64];
        snprintf(cname, sizeof(cname), "L8BadAttrs_%zu", i);
        Class cls = make_dyn_class(cname);
        Class meta = object_getClass(cls);
        class_addMethod(meta, sel_registerName("personaAttributesForPersonaType:"),
                        (IMP)dyn_attrs_noop, badAttrsEncodings[i]);
        IMP orig = class_method_imp(cls, "personaAttributesForPersonaType:");

        l8files_set_test_classes(cname, "L8TestPersona", "L8TestUserManager", "L8TestURL");
        (void)l8files_install_if_ready();
        check(badAttrsEncodings[i],
              class_method_imp(cls, "personaAttributesForPersonaType:") == orig);
        l8files_reset_for_test();
    }

    /* 2. Mismatched encodings on the other 4 methods while base method is valid */
    Class goodAttrs = make_dyn_class("L8BadOthers_Attrs");
    class_addMethod(object_getClass(goodAttrs),
                    sel_registerName("personaAttributesForPersonaType:"),
                    (IMP)dyn_attrs_noop, "@@:Q");
    class_addMethod(object_getClass(goodAttrs),
                    sel_registerName("personaAttributesForPersonaType:withError:"),
                    (IMP)dyn_attrs_noop, "@@:Q@"); /* missing pointer ^@ */

    Class badPersona = make_dyn_class("L8BadOthers_Persona");
    class_addMethod(badPersona, sel_registerName("isPersonalPersona"),
                    (IMP)dyn_void_stub, "i@:"); /* int instead of B/c */

    Class badURL = make_dyn_class("L8BadOthers_URL");
    class_addMethod(object_getClass(badURL),
                    sel_registerName("fp_personaSharedDirectory"),
                    (IMP)dyn_void_stub, "v@:"); /* void return */
    class_addMethod(object_getClass(badURL),
                    sel_registerName("fp_homeDirectory"),
                    (IMP)dyn_attrs_noop, "@@:@"); /* wrong arity 3 */

    IMP origErr = class_method_imp(goodAttrs, "personaAttributesForPersonaType:withError:");
    IMP origPers = instance_method_imp(badPersona, "isPersonalPersona");
    IMP origSh = class_method_imp(badURL, "fp_personaSharedDirectory");
    IMP origHm = class_method_imp(badURL, "fp_homeDirectory");

    l8files_set_test_classes("L8BadOthers_Attrs", "L8BadOthers_Persona",
                             "L8TestUserManager", "L8BadOthers_URL");
    (void)l8files_install_if_ready();

    check("rejects mismatched personaAttributesForPersonaType:withError: (@@:Q@)",
          class_method_imp(goodAttrs, "personaAttributesForPersonaType:withError:") == origErr);
    check("rejects mismatched isPersonalPersona (i@:)",
          instance_method_imp(badPersona, "isPersonalPersona") == origPers);
    check("rejects mismatched fp_personaSharedDirectory (v@:)",
          class_method_imp(badURL, "fp_personaSharedDirectory") == origSh);
    check("rejects mismatched fp_homeDirectory (@@:@)",
          class_method_imp(badURL, "fp_homeDirectory") == origHm);
    l8files_reset_for_test();

    /* 3. Valid alternate integer/bool encodings: q, I, i and c */
    struct {
        const char *enc1;
        const char *enc2;
        IMP imp1;
        IMP imp2;
    } variants[] = {
        {"@@:q", "@@:q^@", (IMP)dyn_attrs_q, (IMP)dyn_attrs_err_q},
        {"@@:I", "@@:I^@", (IMP)dyn_attrs_I, (IMP)dyn_attrs_err_I},
        {"@@:i", "@@:i^@", (IMP)dyn_attrs_i, (IMP)dyn_attrs_err_i},
    };
    for (size_t v = 0; v < sizeof(variants) / sizeof(variants[0]); v++) {
        char aname[64], pname[64];
        snprintf(aname, sizeof(aname), "L8VarAttrs_%zu", v);
        snprintf(pname, sizeof(pname), "L8VarPersona_%zu", v);
        Class aCls = make_dyn_class(aname);
        class_addMethod(object_getClass(aCls),
                        sel_registerName("personaAttributesForPersonaType:"),
                        variants[v].imp1, variants[v].enc1);
        class_addMethod(object_getClass(aCls),
                        sel_registerName("personaAttributesForPersonaType:withError:"),
                        variants[v].imp2, variants[v].enc2);
        Class pCls = make_dyn_class(pname);
        class_addMethod(pCls, sel_registerName("isPersonalPersona"),
                        (IMP)dyn_is_personal_c, "c@:");

        l8files_set_test_classes(aname, pname, "L8TestUserManager", "L8TestURL");
        check(variants[v].enc1, l8files_install_if_ready());

        id r0 = nil;
        id r5 = nil;
        id r0e = nil;
        NSError *ve = nil;
        if (v == 0) {
            r0 = ((id (*)(id, SEL, long long))objc_msgSend)(
                (id)aCls, sel_registerName("personaAttributesForPersonaType:"), 0LL);
            r5 = ((id (*)(id, SEL, long long))objc_msgSend)(
                (id)aCls, sel_registerName("personaAttributesForPersonaType:"), 5LL);
            r0e = ((id (*)(id, SEL, long long, NSError **))objc_msgSend)(
                (id)aCls, sel_registerName("personaAttributesForPersonaType:withError:"), 0LL, &ve);
        } else if (v == 1) {
            r0 = ((id (*)(id, SEL, unsigned int))objc_msgSend)(
                (id)aCls, sel_registerName("personaAttributesForPersonaType:"), 0U);
            r5 = ((id (*)(id, SEL, unsigned int))objc_msgSend)(
                (id)aCls, sel_registerName("personaAttributesForPersonaType:"), 5U);
            r0e = ((id (*)(id, SEL, unsigned int, NSError **))objc_msgSend)(
                (id)aCls, sel_registerName("personaAttributesForPersonaType:withError:"), 0U, &ve);
        } else {
            r0 = ((id (*)(id, SEL, int))objc_msgSend)(
                (id)aCls, sel_registerName("personaAttributesForPersonaType:"), 0);
            r5 = ((id (*)(id, SEL, int))objc_msgSend)(
                (id)aCls, sel_registerName("personaAttributesForPersonaType:"), 5);
            r0e = ((id (*)(id, SEL, int, NSError **))objc_msgSend)(
                (id)aCls, sel_registerName("personaAttributesForPersonaType:withError:"), 0, &ve);
        }
        id pObj = [pCls new];
        signed char pers = ((signed char (*)(id, SEL))objc_msgSend)(
            pObj, sel_registerName("isPersonalPersona"));
        [pObj release];

        check("variant enc synthesizes type 0, passes type 5, clears error, hooks c@:",
              r0 != nil && r5 == nil && r0e != nil && ve == nil && pers == 1);
        l8files_reset_for_test();
    }

    /* 4. Minimal attributes class without optional setters does not crash */
    Class minAttrs = make_dyn_class("L8MinimalAttrs");
    class_addMethod(object_getClass(minAttrs),
                    sel_registerName("personaAttributesForPersonaType:"),
                    (IMP)dyn_attrs_noop, "@@:Q");
    l8files_set_test_classes("L8MinimalAttrs", "L8TestPersona",
                             "L8TestUserManager", "L8TestURL");
    check("minimal attrs: installs cleanly", l8files_install_if_ready());
    id minSynth = ((id (*)(id, SEL, unsigned long long))objc_msgSend)(
        (id)minAttrs, sel_registerName("personaAttributesForPersonaType:"), 0ULL);
    check("minimal attrs without setters synthesizes safely without throwing",
          minSynth != nil);
    l8files_reset_for_test();

    clear_marker_path();
}

static void test_deferred_framework_loading(void) {
    setenv("L8_FILES_TEST_PROGNAME", "MobileSafari", 1);
    setenv("L8_FILES_TEST_EUID", "501", 1);
    create_regular_marker(0600);

    Class urlCls = make_dyn_class("L8DeferredURL");

    /* Phase A: UserManagement absent -> URL must NOT be swizzled prematurely */
    class_addMethod(object_getClass(urlCls), sel_registerName("fp_personaSharedDirectory"),
                    (IMP)dyn_url_nil, "@@:");
    IMP origBeforeUM = class_method_imp(urlCls, "fp_personaSharedDirectory");
    l8files_set_test_classes("L8NoSuchAttrsClass", "L8TestPersona",
                             "L8TestUserManager", "L8DeferredURL");
    check("deferred: UM absent -> returns NO and does not swizzle URL",
          !l8files_install_if_ready() &&
          class_method_imp(urlCls, "fp_personaSharedDirectory") == origBeforeUM);
    l8files_reset_for_test();

    /* Phase B: UM loaded, FileProvider not yet loaded -> returns NO; then FP loads -> returns YES */
    Class urlLazy = make_dyn_class("L8LazyURL");
    l8files_set_test_classes("L8TestPersonaAttributes", "L8TestPersona",
                             "L8TestUserManager", "L8LazyURL");
    check("deferred: UM loaded without FP -> returns NO (waits for FP)",
          !l8files_install_if_ready());

    class_addMethod(object_getClass(urlLazy), sel_registerName("fp_personaSharedDirectory"),
                    (IMP)dyn_url_nil, "@@:");
    class_addMethod(object_getClass(urlLazy), sel_registerName("fp_homeDirectory"),
                    (IMP)dyn_url_nil, "@@:");
    check("deferred: once FP loads -> returns YES and hooks both URL methods",
          l8files_install_if_ready() &&
          ((id (*)(id, SEL))objc_msgSend)((id)urlLazy, sel_registerName("fp_personaSharedDirectory")) != nil &&
          ((id (*)(id, SEL))objc_msgSend)((id)urlLazy, sel_registerName("fp_homeDirectory")) != nil);

    clear_marker_path();
    l8files_reset_for_test();
}

static void test_minimal_persona_without_optional_selectors(void) {
    setenv("L8_FILES_TEST_PROGNAME", "Files", 1);
    create_regular_marker(0600);

    l8files_set_test_classes("L8TestPersonaAttributes", "L8TestMinimalPersona",
                             "L8TestUserManager", "L8TestURL");
    check("minimal persona: installs cleanly", l8files_install_if_ready());

    L8TestMinimalPersona *mp = [L8TestMinimalPersona new];
    mp.stubIsPersonal = NO;
    check("minimal persona without enterprise/guest/system selectors returns YES",
          [mp isPersonalPersona] == YES);
    [mp release];

    clear_marker_path();
    l8files_reset_for_test();
}

int main(void) {
    @autoreleasepool {
        if (getenv("L8_FILES_MARKER_PATH") != NULL) {
            snprintf(gMarkerPath, sizeof(gMarkerPath), "%s", getenv("L8_FILES_MARKER_PATH"));
            snprintf(gMarkerTargetPath, sizeof(gMarkerTargetPath), "%s.target", gMarkerPath);
        } else {
            snprintf(gSandboxDir, sizeof(gSandboxDir), "/tmp/l8files-host-%d", getpid());
            mkdir(gSandboxDir, 0700);
            snprintf(gMarkerPath, sizeof(gMarkerPath), "%s/marker", gSandboxDir);
            snprintf(gMarkerTargetPath, sizeof(gMarkerTargetPath), "%s/target", gSandboxDir);
            setenv("L8_FILES_MARKER_PATH", gMarkerPath, 1);
        }

        test_process_allowlist();
        test_genuine_personal_persona_passthrough();
        test_marker_and_hooks_when_missing_personal();
        test_encoding_rejections_and_variants();
        test_deferred_framework_loading();
        test_minimal_persona_without_optional_selectors();

        clear_marker_path();
        if (gSandboxDir[0] != '\0') {
            rmdir(gSandboxDir);
        }

        if (gFailures != 0) {
            fprintf(stderr, "FAIL: %d l8files self-test assertion(s) failed\n", gFailures);
            return 1;
        }
        puts("PASS: all l8files host self-tests passed");
        return 0;
    }
}
