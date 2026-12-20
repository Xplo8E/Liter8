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
#define L8_FILES_HOST_CONFIG_CLASS "L8TestHostConfig"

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
static id gStubUniqueAttrs = nil;
static NSString *gStubUniqueMatch = nil;
static NSError *gStubAttrsError = nil;
static BOOL gStubAttrsSawNullError = NO;
static int gStubAttrsCalls = 0;
static int gStubAttrsErrCalls = 0;
static int gStubUniqueAttrsCalls = 0;
static int gStubUniqueAttrsErrCalls = 0;

static NSArray *gStubListPersonas = nil;
static NSError *gStubListError = nil;
static int gStubListCalls = 0;
static int gStubListErrCalls = 0;

static id gStubCurrentPersona = nil;
static BOOL gStubPersonaTriggerReentrancy = NO;

static BOOL gStubCopyCtxReturnsNil = NO;
static NSError *gStubCopyCtxError = nil;
static int gStubCopyCtxCalls = 0;
static int gStubRestoreCtxCalls = 0;
static id gStubLastRestoredCtx = nil;
static int gStubAdoptUniqueCalls = 0;
static int gStubAdoptIdentityCalls = 0;
static int gStubBgUniqueCalls = 0;
static int gStubBgIdentityCalls = 0;
static NSString *gStubAdoptSucceedsForUUID = nil;
static NSString *gStubAdoptLastStr = nil;

static NSURL *gStubFpSharedDir = nil;
static NSURL *gStubFpHomeDir = nil;
static int gStubFpSharedCalls = 0;
static int gStubFpHomeCalls = 0;

static int gStubSetLaunchPersonaCalls = 0;
static id gStubLastLaunchPersona = nil;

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
@property (assign, nonatomic) BOOL isDefaultPersona;
@property (retain, nonatomic) NSURL *personaLayoutPathURL;
+ (instancetype)personaAttributesForPersonaType:(NSUInteger)type;
+ (instancetype)personaAttributesForPersonaType:(NSUInteger)type withError:(NSError **)error;
+ (instancetype)personaAttributesForPersonaUniqueString:(NSString *)uniqueString;
+ (instancetype)personaAttributesForPersonaUniqueString:(NSString *)uniqueString withError:(NSError **)error;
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
+ (instancetype)personaAttributesForPersonaUniqueString:(NSString *)uniqueString {
    gStubUniqueAttrsCalls++;
    if (gStubUniqueAttrs != nil && gStubUniqueMatch != nil &&
        uniqueString != nil && [uniqueString isEqualToString:gStubUniqueMatch]) {
        return gStubUniqueAttrs;
    }
    return nil;
}
+ (instancetype)personaAttributesForPersonaUniqueString:(NSString *)uniqueString withError:(NSError **)error {
    gStubUniqueAttrsErrCalls++;
    if (gStubUniqueAttrs != nil && gStubUniqueMatch != nil &&
        uniqueString != nil && [uniqueString isEqualToString:gStubUniqueMatch]) {
        if (error != NULL) {
            *error = nil;
        }
        return gStubUniqueAttrs;
    }
    if (error != NULL) {
        *error = gStubAttrsError != nil
                     ? gStubAttrsError
                     : [NSError errorWithDomain:@"L8TestUM" code:43 userInfo:nil];
    }
    return nil;
}
@end

@interface L8TestRealContext : NSObject
@end
@implementation L8TestRealContext
@end

@interface L8TestPersona : NSObject
@property (copy, nonatomic) NSString *userPersonaUniqueString;
@property (assign, nonatomic) NSUInteger userPersonaType;
@property (assign, nonatomic) BOOL stubIsPersonal;
@property (assign, nonatomic) BOOL stubIsDefault;
@property (assign, nonatomic) BOOL isEnterprisePersona;
@property (assign, nonatomic) BOOL isGuestPersona;
@property (assign, nonatomic) BOOL isSystemPersona;
@property (assign, nonatomic) BOOL isDataSeparatedPersona;
- (BOOL)isPersonalPersona;
- (BOOL)isDefaultPersona;
- (id)copyCurrentPersonaContextWithError:(NSError **)error;
- (NSError *)generateAndRestorePersonaContextWithPersonaUniqueString:(NSString *)uniqueString;
- (NSError *)generateAndRestorePersonaContextWithIdentityString:(NSString *)identityString;
- (NSError *)restorePersonaWithSavedPersonaContext:(id)context;
- (NSError *)createPersonaContextForBackgroundProcessingWithPersonaUniqueString:(NSString *)uniqueString;
- (NSError *)createPersonaContextForBackgroundProcessingWithIdentityString:(NSString *)identityString;
@end

@implementation L8TestPersona
- (instancetype)init {
    self = [super init];
    if (self != nil) {
        _userPersonaType = 1000;
    }
    return self;
}
- (void)dealloc {
    [_userPersonaUniqueString release];
    [super dealloc];
}
- (BOOL)isPersonalPersona {
    return _stubIsPersonal;
}
- (BOOL)isDefaultPersona {
    return _stubIsDefault;
}
- (id)copyCurrentPersonaContextWithError:(NSError **)error {
    gStubCopyCtxCalls++;
    if (gStubCopyCtxReturnsNil) {
        if (error != NULL) {
            *error = gStubCopyCtxError != nil
                         ? gStubCopyCtxError
                         : [NSError errorWithDomain:@"L8TestUM" code:77 userInfo:nil];
        }
        return nil;
    }
    if (error != NULL) {
        *error = nil;
    }
    return [L8TestRealContext new];
}
- (NSError *)generateAndRestorePersonaContextWithPersonaUniqueString:(NSString *)uniqueString {
    gStubAdoptUniqueCalls++;
    [gStubAdoptLastStr release];
    gStubAdoptLastStr = [uniqueString copy];
    if (gStubAdoptSucceedsForUUID != nil && uniqueString != nil &&
        [uniqueString isEqualToString:gStubAdoptSucceedsForUUID]) {
        self.userPersonaUniqueString = uniqueString;
        self.userPersonaType = 2;
        self.isEnterprisePersona = YES;
        return nil;
    }
    return [NSError errorWithDomain:@"L8TestUM" code:99 userInfo:nil];
}
- (NSError *)generateAndRestorePersonaContextWithIdentityString:(NSString *)identityString {
    gStubAdoptIdentityCalls++;
    return [self generateAndRestorePersonaContextWithPersonaUniqueString:identityString];
}
- (NSError *)restorePersonaWithSavedPersonaContext:(id)context {
    gStubRestoreCtxCalls++;
    gStubLastRestoredCtx = context;
    if (self.isEnterprisePersona && gStubAdoptSucceedsForUUID != nil &&
        [self.userPersonaUniqueString isEqualToString:gStubAdoptSucceedsForUUID]) {
        self.isEnterprisePersona = NO;
        self.userPersonaUniqueString = nil;
        self.userPersonaType = 1000;
    }
    return nil;
}
- (NSError *)createPersonaContextForBackgroundProcessingWithPersonaUniqueString:(NSString *)uniqueString {
    gStubBgUniqueCalls++;
    [gStubAdoptLastStr release];
    gStubAdoptLastStr = [uniqueString copy];
    if (gStubAdoptSucceedsForUUID != nil && uniqueString != nil &&
        [uniqueString isEqualToString:gStubAdoptSucceedsForUUID]) {
        return nil;
    }
    return [NSError errorWithDomain:@"L8TestUM" code:98 userInfo:nil];
}
- (NSError *)createPersonaContextForBackgroundProcessingWithIdentityString:(NSString *)identityString {
    gStubBgIdentityCalls++;
    return [self createPersonaContextForBackgroundProcessingWithPersonaUniqueString:identityString];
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
- (NSArray *)listAllPersonaWithAttributes;
- (NSArray *)listAllPersonaAttributesWithError:(NSError **)error;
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
- (NSArray *)listAllPersonaWithAttributes {
    gStubListCalls++;
    return [self listAllPersonaAttributesWithError:NULL];
}
- (NSArray *)listAllPersonaAttributesWithError:(NSError **)error {
    gStubListErrCalls++;
    if (gStubListPersonas != nil) {
        if (error != NULL) {
            *error = nil;
        }
        return gStubListPersonas;
    }
    if (error != NULL) {
        *error = gStubListError != nil
                     ? gStubListError
                     : [NSError errorWithDomain:@"L8TestUM" code:55 userInfo:nil];
    }
    return nil;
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

@interface L8TestEXPersona : NSObject
@property (copy, nonatomic) NSString *personaUniqueString;
@end

@implementation L8TestEXPersona
- (void)dealloc {
    [_personaUniqueString release];
    [super dealloc];
}
@end

@interface L8TestHostConfig : NSObject
- (void)setLaunchPersona:(id)persona;
@end

@implementation L8TestHostConfig
- (void)setLaunchPersona:(id)persona {
    gStubSetLaunchPersonaCalls++;
    [gStubLastLaunchPersona release];
    gStubLastLaunchPersona = [persona retain];
}
@end

@interface L8TestBadHostConfig : NSObject
- (id)setLaunchPersona:(id)persona;
@end

@implementation L8TestBadHostConfig
- (id)setLaunchPersona:(id)persona {
    return persona;
}
@end

static int fake_kpersona_find_empty(int persona_type, uid_t *id, size_t *idlen) {
    (void)persona_type; (void)id;
    if (idlen != NULL) *idlen = 0;
    return 0;
}

static int fake_kpersona_find_default_1000(int persona_type, uid_t *id, size_t *idlen) {
    if (persona_type != 5 || id == NULL || idlen == NULL || *idlen < 1) {
        return 0;
    }
    id[0] = 1000;
    *idlen = 1;
    return 1;
}

static int fake_kpersona_info_valid(uid_t id, struct l8files_kpersona_info_v2 *info) {
    if (info == NULL || id != 1000) {
        return -1;
    }
    info->persona_id = 1000;
    info->persona_type = 5;
    info->persona_uid = 501;
    snprintf(info->persona_name, sizeof(info->persona_name), "%s",
             "5D467AC3-A1A9-446E-887A-C52C104384B1");
    return 0;
}

static int fake_kpersona_info_wrong_uid(uid_t id, struct l8files_kpersona_info_v2 *info) {
    if (info == NULL || id != 1000) {
        return -1;
    }
    info->persona_id = 1000;
    info->persona_type = 5;
    info->persona_uid = 0;
    snprintf(info->persona_name, sizeof(info->persona_name), "%s",
             "99999999-1111-2222-3333-444444444444");
    return 0;
}

static int fake_kpersona_info_eperm(uid_t id, struct l8files_kpersona_info_v2 *info) {
    (void)id; (void)info;
    errno = EPERM;
    return -1;
}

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

static long long dyn_ptype_q(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return 1000LL;
}
static unsigned int dyn_ptype_I(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return 1000U;
}
static int dyn_ptype_i(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return 1000;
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
        "com.apple.DocumentManagerCore.Downloads",
        "com.apple.DocumentManagerCore.Rename",
        "SaveToFiles",
        "com.apple.DocumentManager.Service",
        "MobileSafari",
        "BrowserEngineKit.Intermediary",
        "bird",
        "com.apple.CloudDocs.iCloudDriveFileProvider",
        "com.apple.CloudDocs.MobileDocumentsFileProviderUI",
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
    IMP origU = class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaUniqueString:");
    IMP origUE = class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaUniqueString:withError:");
    IMP origList = instance_method_imp([L8TestUserManager class], "listAllPersonaWithAttributes");
    IMP origListE = instance_method_imp([L8TestUserManager class], "listAllPersonaAttributesWithError:");
    IMP origP = instance_method_imp([L8TestPersona class], "isPersonalPersona");
    IMP origD = instance_method_imp([L8TestPersona class], "isDefaultPersona");
    IMP origPUniq = instance_method_imp([L8TestPersona class], "userPersonaUniqueString");
    IMP origPType = instance_method_imp([L8TestPersona class], "userPersonaType");
    IMP origCopyCtx = instance_method_imp([L8TestPersona class], "copyCurrentPersonaContextWithError:");
    IMP origGenUniq = instance_method_imp([L8TestPersona class], "generateAndRestorePersonaContextWithPersonaUniqueString:");
    IMP origRestoreCtx = instance_method_imp([L8TestPersona class], "restorePersonaWithSavedPersonaContext:");
    IMP origBgUniq = instance_method_imp([L8TestPersona class], "createPersonaContextForBackgroundProcessingWithPersonaUniqueString:");
    IMP origS = class_method_imp([L8TestURL class], "fp_personaSharedDirectory");
    IMP origH = class_method_imp([L8TestURL class], "fp_homeDirectory");

    BOOL ready = l8files_install_if_ready();
    check("genuine personal persona: install_if_ready returns YES", ready);
    check("genuine personal persona: zero swizzling performed",
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:") == origA &&
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaType:withError:") == origAE &&
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaUniqueString:") == origU &&
          class_method_imp([L8TestPersonaAttributes class], "personaAttributesForPersonaUniqueString:withError:") == origUE &&
          instance_method_imp([L8TestUserManager class], "listAllPersonaWithAttributes") == origList &&
          instance_method_imp([L8TestUserManager class], "listAllPersonaAttributesWithError:") == origListE &&
          instance_method_imp([L8TestPersona class], "isPersonalPersona") == origP &&
          instance_method_imp([L8TestPersona class], "isDefaultPersona") == origD &&
          instance_method_imp([L8TestPersona class], "userPersonaUniqueString") == origPUniq &&
          instance_method_imp([L8TestPersona class], "userPersonaType") == origPType &&
          instance_method_imp([L8TestPersona class], "copyCurrentPersonaContextWithError:") == origCopyCtx &&
          instance_method_imp([L8TestPersona class], "generateAndRestorePersonaContextWithPersonaUniqueString:") == origGenUniq &&
          instance_method_imp([L8TestPersona class], "restorePersonaWithSavedPersonaContext:") == origRestoreCtx &&
          instance_method_imp([L8TestPersona class], "createPersonaContextForBackgroundProcessingWithPersonaUniqueString:") == origBgUniq &&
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

    /* 2. Mismatched encodings on the other methods while base method is valid */
    Class goodAttrs = make_dyn_class("L8BadOthers_Attrs");
    class_addMethod(object_getClass(goodAttrs),
                    sel_registerName("personaAttributesForPersonaType:"),
                    (IMP)dyn_attrs_noop, "@@:Q");
    class_addMethod(object_getClass(goodAttrs),
                    sel_registerName("personaAttributesForPersonaType:withError:"),
                    (IMP)dyn_attrs_noop, "@@:Q@"); /* missing pointer ^@ */
    class_addMethod(object_getClass(goodAttrs),
                    sel_registerName("personaAttributesForPersonaUniqueString:withError:"),
                    (IMP)dyn_attrs_noop, "@@:@"); /* arity 3 instead of 4 */

    Class badManager = make_dyn_class("L8BadOthers_Manager");
    class_addMethod(badManager, sel_registerName("listAllPersonaAttributesWithError:"),
                    (IMP)dyn_attrs_noop, "@@:@"); /* @ instead of ^@ */

    Class badPersona = make_dyn_class("L8BadOthers_Persona");
    class_addMethod(badPersona, sel_registerName("isPersonalPersona"),
                    (IMP)dyn_void_stub, "i@:"); /* int instead of B/c */
    class_addMethod(badPersona, sel_registerName("isDefaultPersona"),
                    (IMP)dyn_void_stub, "Q@:");
    class_addMethod(badPersona, sel_registerName("userPersonaUniqueString"),
                    (IMP)dyn_void_stub, "v@:");
    class_addMethod(badPersona, sel_registerName("userPersonaType"),
                    (IMP)dyn_void_stub, "@@:"); /* object instead of int */
    class_addMethod(badPersona, sel_registerName("copyCurrentPersonaContextWithError:"),
                    (IMP)dyn_attrs_noop, "@@:@"); /* missing ^@ */
    class_addMethod(badPersona, sel_registerName("generateAndRestorePersonaContextWithPersonaUniqueString:"),
                    (IMP)dyn_void_stub, "v@:@"); /* void return */

    Class badURL = make_dyn_class("L8BadOthers_URL");
    class_addMethod(object_getClass(badURL),
                    sel_registerName("fp_personaSharedDirectory"),
                    (IMP)dyn_void_stub, "v@:"); /* void return */
    class_addMethod(object_getClass(badURL),
                    sel_registerName("fp_homeDirectory"),
                    (IMP)dyn_attrs_noop, "@@:@"); /* wrong arity 3 */

    IMP origErr = class_method_imp(goodAttrs, "personaAttributesForPersonaType:withError:");
    IMP origUErr = class_method_imp(goodAttrs, "personaAttributesForPersonaUniqueString:withError:");
    IMP origListErr = instance_method_imp(badManager, "listAllPersonaAttributesWithError:");
    IMP origPers = instance_method_imp(badPersona, "isPersonalPersona");
    IMP origDef = instance_method_imp(badPersona, "isDefaultPersona");
    IMP origUniq = instance_method_imp(badPersona, "userPersonaUniqueString");
    IMP origPType = instance_method_imp(badPersona, "userPersonaType");
    IMP origCopyCtx = instance_method_imp(badPersona, "copyCurrentPersonaContextWithError:");
    IMP origGenUniq = instance_method_imp(badPersona, "generateAndRestorePersonaContextWithPersonaUniqueString:");
    IMP origSh = class_method_imp(badURL, "fp_personaSharedDirectory");
    IMP origHm = class_method_imp(badURL, "fp_homeDirectory");

    l8files_set_test_classes("L8BadOthers_Attrs", "L8BadOthers_Persona",
                             "L8BadOthers_Manager", "L8BadOthers_URL");
    (void)l8files_install_if_ready();

    check("rejects mismatched personaAttributesForPersonaType:withError: (@@:Q@)",
          class_method_imp(goodAttrs, "personaAttributesForPersonaType:withError:") == origErr);
    check("rejects mismatched personaAttributesForPersonaUniqueString:withError: (@@:@)",
          class_method_imp(goodAttrs, "personaAttributesForPersonaUniqueString:withError:") == origUErr);
    check("rejects mismatched listAllPersonaAttributesWithError: (@@:@)",
          instance_method_imp(badManager, "listAllPersonaAttributesWithError:") == origListErr);
    check("rejects mismatched isPersonalPersona (i@:)",
          instance_method_imp(badPersona, "isPersonalPersona") == origPers);
    check("rejects mismatched isDefaultPersona (Q@:)",
          instance_method_imp(badPersona, "isDefaultPersona") == origDef);
    check("rejects mismatched userPersonaUniqueString (v@:)",
          instance_method_imp(badPersona, "userPersonaUniqueString") == origUniq);
    check("rejects mismatched userPersonaType (@@:)",
          instance_method_imp(badPersona, "userPersonaType") == origPType);
    check("rejects mismatched copyCurrentPersonaContextWithError: (@@:@)",
          instance_method_imp(badPersona, "copyCurrentPersonaContextWithError:") == origCopyCtx);
    check("rejects mismatched generateAndRestorePersonaContextWithPersonaUniqueString: (v@:@)",
          instance_method_imp(badPersona, "generateAndRestorePersonaContextWithPersonaUniqueString:") == origGenUniq);
    check("rejects mismatched fp_personaSharedDirectory (v@:)",
          class_method_imp(badURL, "fp_personaSharedDirectory") == origSh);
    check("rejects mismatched fp_homeDirectory (@@:@)",
          class_method_imp(badURL, "fp_homeDirectory") == origHm);
    l8files_reset_for_test();

    /* 3. Valid alternate integer/bool encodings: q, I, i and c */
    struct {
        const char *enc1;
        const char *enc2;
        const char *encPType;
        IMP imp1;
        IMP imp2;
        IMP impPType;
    } variants[] = {
        {"@@:q", "@@:q^@", "q@:", (IMP)dyn_attrs_q, (IMP)dyn_attrs_err_q, (IMP)dyn_ptype_q},
        {"@@:I", "@@:I^@", "I@:", (IMP)dyn_attrs_I, (IMP)dyn_attrs_err_I, (IMP)dyn_ptype_I},
        {"@@:i", "@@:i^@", "i@:", (IMP)dyn_attrs_i, (IMP)dyn_attrs_err_i, (IMP)dyn_ptype_i},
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
        class_addMethod(pCls, sel_registerName("isDefaultPersona"),
                        (IMP)dyn_is_personal_c, "c@:");
        class_addMethod(pCls, sel_registerName("userPersonaType"),
                        variants[v].impPType, variants[v].encPType);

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
        signed char defP = ((signed char (*)(id, SEL))objc_msgSend)(
            pObj, sel_registerName("isDefaultPersona"));
        long long ptypeRes = -1;
        if (v == 0) {
            ptypeRes = ((long long (*)(id, SEL))objc_msgSend)(pObj, sel_registerName("userPersonaType"));
        } else if (v == 1) {
            ptypeRes = (long long)((unsigned int (*)(id, SEL))objc_msgSend)(pObj, sel_registerName("userPersonaType"));
        } else {
            ptypeRes = (long long)((int (*)(id, SEL))objc_msgSend)(pObj, sel_registerName("userPersonaType"));
        }
        [pObj release];

        check("variant enc synthesizes type 0, passes type 5, clears error, hooks c@: & int userPersonaType",
              r0 != nil && r5 == nil && r0e != nil && ve == nil &&
              pers == 1 && defP == 1 && ptypeRes == 0);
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

    /* Phase C: a class that is not there yet must leave the image callback
     * armed, and the callback must stop once every hook is resolved. Phase B
     * left everything resolved, so start from a clean slate. */
    l8files_reset_for_test();
    l8files_set_test_classes("L8NoSuchAttrsClass", "L8TestPersona",
                             "L8TestUserManager", "L8TestURL");
    check("missing class leaves the set unresolved", !l8files_install_if_ready());
    l8files_test_arm_count = 0;
    l8files_rearm_if_incomplete();
    check("unresolved set re-arms the image callback", l8files_test_arm_count == 1);

    l8files_set_test_classes("L8TestPersonaAttributes", "L8TestPersona",
                             "L8TestUserManager", "L8TestURL");
    check("later image resolves the set", l8files_install_if_ready());
    l8files_test_arm_count = 0;
    l8files_rearm_if_incomplete();
    check("resolved set stops re-arming", l8files_test_arm_count == 0);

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

static void test_persona_adoption_and_fpperform_flow(void) {
    setenv("L8_FILES_TEST_PROGNAME", "fileproviderd", 1);
    setenv("L8_FILES_TEST_EUID", "501", 1);
    setenv("L8_FILES_FALLBACK_HOME", "/tmp/l8-mobile-home", 1);
    gStubGenuineType0Attrs = nil;
    gStubOtherTypeAttrs = nil;
    gStubUniqueAttrs = nil;
    gStubUniqueMatch = nil;
    gStubListPersonas = nil;
    gStubListError = nil;
    gStubCurrentPersona = nil;
    gStubCopyCtxReturnsNil = NO;
    gStubAdoptSucceedsForUUID = nil;
    clear_marker_path();

    check("adoption flow: install_if_ready succeeds", l8files_install_if_ready());

    L8TestPersona *noVoucher = [L8TestPersona new]; /* voucher == -1: unique=nil, type=1000 */
    gStubCurrentPersona = noVoucher;
    L8TestUserManager *mgr = [L8TestUserManager sharedManager];

    /* 1. Marker disabled -> 100% pass-through on all new hooks */
    NSError *err = nil;
    gStubAdoptUniqueCalls = 0;
    NSError *disabledAdoptErr =
        [noVoucher generateAndRestorePersonaContextWithPersonaUniqueString:L8_FILES_FALLBACK_UUID];
    check("marker disabled: userPersonaUniqueString/type/default pass through raw",
          [noVoucher userPersonaUniqueString] == nil &&
          [noVoucher userPersonaType] == 1000 &&
          [noVoucher isDefaultPersona] == NO);
    check("marker disabled: listAll & unique lookup & adopt pass through stock",
          [mgr listAllPersonaAttributesWithError:&err] == nil && err.code == 55 &&
          [L8TestPersonaAttributes personaAttributesForPersonaUniqueString:L8_FILES_FALLBACK_UUID withError:&err] == nil && err.code == 43 &&
          disabledAdoptErr != nil && disabledAdoptErr.code == 99 && gStubAdoptUniqueCalls == 1);

    /* 2. Marker armed: baseline voucher == -1 aligns with type 0 fallback */
    create_regular_marker(0600);
    L8TestPersonaAttributes *attrs0 = [L8TestPersonaAttributes personaAttributesForPersonaType:0];
    NSString *existingStr = [noVoucher userPersonaUniqueString];
    check("armed voucher=-1: requested & existing persona strings are non-nil and equal",
          attrs0 != nil &&
          existingStr != nil &&
          [existingStr isEqualToString:L8_FILES_FALLBACK_UUID] &&
          [attrs0.userPersonaUniqueString isEqualToString:existingStr] &&
          attrs0.isPersonalPersona == YES &&
          attrs0.isDefaultPersona == YES &&
          [noVoucher userPersonaType] == 0 &&
          [noVoucher isPersonalPersona] == YES &&
          [noVoucher isDefaultPersona] == YES);

    /* Unique string lookup strictly scoped to L8_FILES_FALLBACK_UUID */
    err = [NSError errorWithDomain:@"Stale" code:1 userInfo:nil];
    L8TestPersonaAttributes *byFallback =
        [L8TestPersonaAttributes personaAttributesForPersonaUniqueString:L8_FILES_FALLBACK_UUID withError:&err];
    check("unique lookup for fallback UUID succeeds & clears error",
          byFallback != nil && err == nil &&
          [byFallback.userPersonaUniqueString isEqualToString:L8_FILES_FALLBACK_UUID] &&
          byFallback.userPersonaType == 0 &&
          byFallback.isPersonalPersona == YES &&
          byFallback.isDefaultPersona == YES);

    err = nil;
    check("unique lookup for arbitrary non-matching UUID passes through nil + error",
          [L8TestPersonaAttributes personaAttributesForPersonaUniqueString:@"DEAD0000-0000-0000-0000-000000000000"] == nil &&
          [L8TestPersonaAttributes personaAttributesForPersonaUniqueString:@"DEAD0000-0000-0000-0000-000000000000" withError:&err] == nil &&
          err != nil && err.code == 43);

    /* UMUserManager listAllPersona* when empty vs System(99) only */
    err = [NSError errorWithDomain:@"Stale" code:2 userInfo:nil];
    NSArray *listedEmpty = [mgr listAllPersonaAttributesWithError:&err];
    check("listAllPersonaAttributesWithError when nil/empty synthesizes personal+default entry",
          listedEmpty != nil && [listedEmpty count] == 1 && err == nil &&
          [[listedEmpty[0] userPersonaUniqueString] isEqualToString:L8_FILES_FALLBACK_UUID] &&
          [listedEmpty[0] isPersonalPersona] == YES &&
          [listedEmpty[0] isDefaultPersona] == YES);

    NSArray *listedDirect = [mgr listAllPersonaWithAttributes];
    check("listAllPersonaWithAttributes returns single-element array without double append",
          listedDirect != nil && [listedDirect count] == 1 &&
          [[listedDirect[0] userPersonaUniqueString] isEqualToString:L8_FILES_FALLBACK_UUID]);

    L8TestPersonaAttributes *sys99 = [L8TestPersonaAttributes new];
    sys99.userPersonaUniqueString = @"SYSTEM-99-UUID";
    sys99.userPersonaType = 99;
    sys99.isPersonalPersona = NO;
    sys99.isDefaultPersona = NO;
    gStubListPersonas = @[sys99];
    NSArray *listedSys = [mgr listAllPersonaWithAttributes];
    check("listAll with System(99) preserves System and appends Personal fallback",
          listedSys != nil && [listedSys count] == 2 &&
          listedSys[0] == sys99 &&
          [[listedSys[1] userPersonaUniqueString] isEqualToString:L8_FILES_FALLBACK_UUID]);
    gStubListPersonas = nil;
    [sys99 release];

    L8TestPersonaAttributes *brokenDef = [L8TestPersonaAttributes new];
    brokenDef.userPersonaUniqueString = @"";
    brokenDef.userPersonaType = 5;
    brokenDef.isPersonalPersona = NO;
    brokenDef.isDefaultPersona = YES;
    gStubListPersonas = @[brokenDef];
    NSArray *listedBrokenDef = [mgr listAllPersonaWithAttributes];
    check("listAll with empty-UUID Default preserves Default flag on synthesized fallback",
          listedBrokenDef != nil && [listedBrokenDef count] == 2 &&
          [listedBrokenDef[1] isPersonalPersona] == YES &&
          [listedBrokenDef[1] isDefaultPersona] == YES &&
          [[listedBrokenDef[1] userPersonaUniqueString] isEqualToString:L8_FILES_FALLBACK_UUID]);
    gStubListPersonas = nil;
    [brokenDef release];

    /* Non-NSString defensive type checks and nil context restore safety */
    err = nil;
    check("non-NSString unique lookup safely passes through nil + error without throwing",
          [L8TestPersonaAttributes personaAttributesForPersonaUniqueString:(id)@(42) withError:&err] == nil &&
          err != nil && err.code == 43);
    NSError *nonStrAdoptErr = [noVoucher generateAndRestorePersonaContextWithPersonaUniqueString:(id)@(42)];
    check("non-NSString adopt argument safely passes through orig without throwing",
          nonStrAdoptErr != nil && nonStrAdoptErr.code == 99);
    check("restorePersonaWithSavedPersonaContext:nil succeeds safely",
          [noVoucher restorePersonaWithSavedPersonaContext:nil] == nil);

    /* Specialized persona with nil orig unique string does not get spoofed */
    L8TestPersona *entNil = [L8TestPersona new];
    entNil.isEnterprisePersona = YES;
    L8TestPersona *sysNil = [L8TestPersona new];
    sysNil.isSystemPersona = YES;
    gStubCurrentPersona = entNil;
    L8TestPersonaAttributes *attrsWhenEnt = [L8TestPersonaAttributes personaAttributesForPersonaType:0];
    check("enterprise/system nil unique passes through nil while type0 attrs uses fallback UUID",
          [entNil userPersonaUniqueString] == nil &&
          [sysNil userPersonaUniqueString] == nil &&
          [attrsWhenEnt.userPersonaUniqueString isEqualToString:L8_FILES_FALLBACK_UUID]);
    gStubCurrentPersona = noVoucher;
    [sysNil release];
    [entNil release];

    /* Downloads XPC process allowlist end-to-end activation */
    setenv("L8_FILES_TEST_PROGNAME", "com.apple.DocumentManagerCore.Downloads", 1);
    check("DocumentManagerCore.Downloads activates persona + URL fallback",
          [L8TestPersonaAttributes personaAttributesForPersonaType:0] != nil &&
          [[noVoucher userPersonaUniqueString] isEqualToString:L8_FILES_FALLBACK_UUID] &&
          [L8TestURL fp_personaSharedDirectory] != nil);
    setenv("L8_FILES_TEST_PROGNAME", "fileproviderd", 1);

    /* 3. FPPerformWithPersona full save -> adopt -> block -> restore from System persona */
    L8TestPersona *sysPersona = [L8TestPersona new];
    sysPersona.userPersonaUniqueString = @"SYSTEM-99-UUID";
    sysPersona.userPersonaType = 99;
    sysPersona.isSystemPersona = YES;
    gStubCurrentPersona = sysPersona;

    /* Real saved context path */
    gStubCopyCtxReturnsNil = NO;
    gStubAdoptUniqueCalls = 0;
    gStubRestoreCtxCalls = 0;
    gStubLastRestoredCtx = nil;
    err = nil;
    id savedRealCtx = [sysPersona copyCurrentPersonaContextWithError:&err];
    check("FPPerform step 1 (real ctx): copyCurrentPersonaContext returns non-nil ctx & err=nil",
          savedRealCtx != nil && [savedRealCtx isKindOfClass:[L8TestRealContext class]] && err == nil);
    check("FPPerform pre-adopt: System persona stays untouched before adopt",
          [[sysPersona userPersonaUniqueString] isEqualToString:@"SYSTEM-99-UUID"] &&
          [sysPersona userPersonaType] == 99 &&
          [sysPersona isSystemPersona] == YES &&
          [sysPersona isPersonalPersona] == NO);

    NSError *adoptErr = [sysPersona generateAndRestorePersonaContextWithPersonaUniqueString:L8_FILES_FALLBACK_UUID];
    check("FPPerform step 2: adopting fallback UUID succeeds with nil without hitting orig",
          adoptErr == nil && gStubAdoptUniqueCalls == 0);
    check("FPPerform step 3 (inside block): persona becomes synthetic Personal(0)",
          [[sysPersona userPersonaUniqueString] isEqualToString:L8_FILES_FALLBACK_UUID] &&
          [sysPersona userPersonaType] == 0 &&
          [sysPersona isPersonalPersona] == YES &&
          [sysPersona isDefaultPersona] == YES &&
          [sysPersona isSystemPersona] == NO &&
          [sysPersona isEnterprisePersona] == NO &&
          [L8TestURL fp_personaSharedDirectory] != nil);

    /* Ensure non-matching UUID inside/outside synthetic scope passes through orig */
    gStubAdoptIdentityCalls = 0;
    NSError *otherIdErr = [sysPersona generateAndRestorePersonaContextWithIdentityString:@"OTHER-BOGUS-UUID"];
    check("non-matching IdentityString passes through orig once and returns error",
          otherIdErr != nil && otherIdErr.code == 99 &&
          gStubAdoptIdentityCalls == 1 && gStubAdoptUniqueCalls == 1 &&
          [[sysPersona userPersonaUniqueString] isEqualToString:L8_FILES_FALLBACK_UUID]);

    gStubBgUniqueCalls = 0;
    gStubBgIdentityCalls = 0;
    NSError *bgFallbackErr =
        [sysPersona createPersonaContextForBackgroundProcessingWithPersonaUniqueString:L8_FILES_FALLBACK_UUID];
    NSError *bgOtherErr =
        [sysPersona createPersonaContextForBackgroundProcessingWithIdentityString:@"OTHER-BG-UUID"];
    check("background processing adoption scoped strictly to fallback UUID",
          bgFallbackErr == nil && bgOtherErr != nil && bgOtherErr.code == 98 &&
          gStubBgIdentityCalls == 1 && gStubBgUniqueCalls == 1);

    /* Unwind background depth + main depth back cleanly via saved ctx restore */
    /* First pop inner background increment via nil/matching copy+restore check below; first verify restore */
    NSError *restRealErr = [sysPersona restorePersonaWithSavedPersonaContext:savedRealCtx];
    check("FPPerform step 4: restoring real ctx forwards to orig & restores System persona",
          restRealErr == nil &&
          gStubRestoreCtxCalls == 1 && gStubLastRestoredCtx == savedRealCtx &&
          [[sysPersona userPersonaUniqueString] isEqualToString:@"SYSTEM-99-UUID"] &&
          [sysPersona userPersonaType] == 99 &&
          [sysPersona isSystemPersona] == YES &&
          [sysPersona isPersonalPersona] == NO);
    [savedRealCtx release];

    /* 4. Nil copyCurrentPersonaContext path -> L8FilesSyntheticPersonaContext + restore without orig */
    gStubCopyCtxReturnsNil = YES;
    gStubRestoreCtxCalls = 0;
    gStubLastRestoredCtx = nil;
    err = [NSError errorWithDomain:@"Stale" code:3 userInfo:nil];
    id synthCtx = [noVoucher copyCurrentPersonaContextWithError:&err];
    check("copyCurrentPersonaContext fallback when orig returns nil clears error & creates ctx",
          synthCtx != nil && [synthCtx isKindOfClass:[L8FilesSyntheticPersonaContext class]] && err == nil);
    check("synthetic context supports copyWithZone and contextAdopt safely",
          [synthCtx copy] == synthCtx && (([synthCtx release]), YES));
    [synthCtx contextAdopt];

    gStubAdoptIdentityCalls = 0;
    NSError *idAdoptErr = [noVoucher generateAndRestorePersonaContextWithIdentityString:L8_FILES_FALLBACK_UUID];
    check("IdentityString adoption for fallback UUID succeeds without hitting orig",
          idAdoptErr == nil && gStubAdoptIdentityCalls == 0);
    NSError *restSynthErr = [noVoucher restorePersonaWithSavedPersonaContext:synthCtx];
    check("restoring synthetic ctx returns nil without forwarding dummy ctx to orig",
          restSynthErr == nil && gStubRestoreCtxCalls == 0);
    [synthCtx release];
    gStubCopyCtxReturnsNil = NO;

    /* 5. Nested genuine enterprise persona inside synthetic adoption */
    L8TestPersona *nestPersona = [L8TestPersona new];
    gStubCurrentPersona = nestPersona;
    id outerCtx = [nestPersona copyCurrentPersonaContextWithError:NULL];
    (void)[nestPersona generateAndRestorePersonaContextWithPersonaUniqueString:L8_FILES_FALLBACK_UUID];
    check("nested outer scope is synthetic fallback",
          [[nestPersona userPersonaUniqueString] isEqualToString:L8_FILES_FALLBACK_UUID] &&
          [nestPersona isEnterprisePersona] == NO);

    gStubAdoptSucceedsForUUID = @"GENUINE-ENT-UUID";
    id innerCtx = [nestPersona copyCurrentPersonaContextWithError:NULL];
    NSError *entErr = [nestPersona generateAndRestorePersonaContextWithPersonaUniqueString:@"GENUINE-ENT-UUID"];
    check("nested inner genuine Enterprise adoption takes precedence over synthetic outer scope",
          entErr == nil &&
          [[nestPersona userPersonaUniqueString] isEqualToString:@"GENUINE-ENT-UUID"] &&
          [nestPersona userPersonaType] == 2 &&
          [nestPersona isEnterprisePersona] == YES &&
          [nestPersona isPersonalPersona] == NO &&
          [L8TestURL fp_personaSharedDirectory] == nil);
    (void)[nestPersona restorePersonaWithSavedPersonaContext:innerCtx];
    [innerCtx release];
    check("after inner restore, outer synthetic fallback scope resumes cleanly",
          [[nestPersona userPersonaUniqueString] isEqualToString:L8_FILES_FALLBACK_UUID] &&
          [nestPersona isEnterprisePersona] == NO &&
          [nestPersona isPersonalPersona] == YES);
    (void)[nestPersona restorePersonaWithSavedPersonaContext:outerCtx];
    [outerCtx release];
    gStubAdoptSucceedsForUUID = nil;

    /* 6. Removing marker restores pass-through on new hooks immediately */
    clear_marker_path();
    check("removing marker disables userPersonaUniqueString/type/isDefault/listAll hooks",
          [noVoucher userPersonaUniqueString] == nil &&
          [noVoucher userPersonaType] == 1000 &&
          [noVoucher isDefaultPersona] == NO &&
          [mgr listAllPersonaWithAttributes] == nil);

    [nestPersona release];
    [sysPersona release];
    [noVoucher release];
    gStubCurrentPersona = nil;
    l8files_reset_for_test();
}

static void test_kernel_persona_uuid_and_host_config_launch_persona(void) {
    create_regular_marker(0600);
    setenv("L8_FILES_TEST_EUID", "501", 1);

    /* 1. Kernel PERSONA_DEFAULT resolution */
    gTestKPersonaFindByTypeFn = fake_kpersona_find_empty;
    gTestKPersonaInfoFn = fake_kpersona_info_valid;
    check("kernel persona absent -> active fallback uses FEEDEEEE UUID",
          [l8files_active_fallback_uuid() isEqualToString:L8_FILES_FALLBACK_UUID]);

    gTestKPersonaFindByTypeFn = fake_kpersona_find_default_1000;
    gTestKPersonaInfoFn = fake_kpersona_info_wrong_uid;
    check("kernel persona with mismatched uid ignored -> falls back to FEEDEEEE",
          [l8files_active_fallback_uuid() isEqualToString:L8_FILES_FALLBACK_UUID]);

    gTestKPersonaInfoFn = fake_kpersona_info_eperm;
    check("kernel persona EPERM in unentitled daemon -> falls back to FEEDEEEE",
          [l8files_active_fallback_uuid() isEqualToString:L8_FILES_FALLBACK_UUID]);

    gTestKPersonaInfoFn = fake_kpersona_info_valid;
    check("kernel PERSONA_DEFAULT uid=501 resolved cleanly & recognized as fallback UUID",
          [l8files_active_fallback_uuid() isEqualToString:@"5D467AC3-A1A9-446E-887A-C52C104384B1"] &&
          l8files_is_fallback_uuid_string(L8_FILES_FALLBACK_UUID) &&
          l8files_is_fallback_uuid_string(@"5D467AC3-A1A9-446E-887A-C52C104384B1") &&
          !l8files_is_fallback_uuid_string(@"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"));

    L8TestEXPersona *fallbackPersona = [L8TestEXPersona new];
    fallbackPersona.personaUniqueString = L8_FILES_FALLBACK_UUID;
    L8TestEXPersona *kernelFallbackPersona = [L8TestEXPersona new];
    kernelFallbackPersona.personaUniqueString = @"5D467AC3-A1A9-446E-887A-C52C104384B1";
    L8TestEXPersona *enterprisePersona = [L8TestEXPersona new];
    enterprisePersona.personaUniqueString = @"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    L8TestHostConfig *cfg = [L8TestHostConfig new];

    /* 2. Non-fileproviderd processes never swizzle _EXHostConfiguration */
    setenv("L8_FILES_TEST_PROGNAME", "Files", 1);
    gStubGenuineType0Attrs = nil;
    gStubSetLaunchPersonaCalls = 0;
    [gStubLastLaunchPersona release];
    gStubLastLaunchPersona = nil;
    check("non-fileproviderd process installs without host config hook",
          l8files_install_if_ready() && gOrigSetLaunchPersona == NULL);
    [cfg setLaunchPersona:fallbackPersona];
    check("non-fileproviderd setLaunchPersona passes fallback untouched",
          gStubSetLaunchPersonaCalls == 1 && gStubLastLaunchPersona == fallbackPersona);
    l8files_reset_for_test();

    /* 3. Genuine personal persona present -> zero swizzling even in fileproviderd */
    setenv("L8_FILES_TEST_PROGNAME", "fileproviderd", 1);
    L8TestPersonaAttributes *realAttrs = [L8TestPersonaAttributes new];
    realAttrs.userPersonaUniqueString = @"REAL-PERSONAL-UUID";
    gStubGenuineType0Attrs = realAttrs;
    gStubSetLaunchPersonaCalls = 0;
    [gStubLastLaunchPersona release];
    gStubLastLaunchPersona = nil;
    check("fileproviderd with genuine type 0 does not swizzle setLaunchPersona:",
          l8files_install_if_ready() && gOrigSetLaunchPersona == NULL);
    [cfg setLaunchPersona:fallbackPersona];
    check("fileproviderd with genuine type 0 forwards launchPersona untouched",
          gStubSetLaunchPersonaCalls == 1 && gStubLastLaunchPersona == fallbackPersona);
    gStubGenuineType0Attrs = nil;
    [realAttrs release];
    l8files_reset_for_test();

    /* 4. fileproviderd missing type 0: omits fallback launchPersona, preserves genuine */
    gStubSetLaunchPersonaCalls = 0;
    [gStubLastLaunchPersona release];
    gStubLastLaunchPersona = nil;
    check("fileproviderd missing type 0 hooks _EXHostConfiguration setLaunchPersona:",
          l8files_install_if_ready() && gOrigSetLaunchPersona != NULL);
    [cfg setLaunchPersona:fallbackPersona];
    check("fileproviderd setLaunchPersona drops FEEDEEEE fallback to nil",
          gStubSetLaunchPersonaCalls == 1 && gStubLastLaunchPersona == nil);
    gTestKPersonaFindByTypeFn = fake_kpersona_find_default_1000;
    gTestKPersonaInfoFn = fake_kpersona_info_valid;
    [cfg setLaunchPersona:kernelFallbackPersona];
    check("fileproviderd setLaunchPersona drops kernel fallback to nil when type 0 absent",
          gStubSetLaunchPersonaCalls == 2 && gStubLastLaunchPersona == nil);
    [cfg setLaunchPersona:enterprisePersona];
    check("fileproviderd setLaunchPersona preserves genuine non-fallback persona",
          gStubSetLaunchPersonaCalls == 3 && gStubLastLaunchPersona == enterprisePersona);

    clear_marker_path();
    [cfg setLaunchPersona:fallbackPersona];
    check("removing marker restores pass-through on setLaunchPersona:",
          gStubSetLaunchPersonaCalls == 4 && gStubLastLaunchPersona == fallbackPersona);
    l8files_reset_for_test();

    /* 5. Bad encoding on setLaunchPersona: rejected safely */
    create_regular_marker(0600);
    l8files_set_test_host_config_class("L8TestBadHostConfig");
    IMP badBefore = method_getImplementation(
        class_getInstanceMethod([L8TestBadHostConfig class], @selector(setLaunchPersona:)));
    check("bad setLaunchPersona: encoding rejected cleanly",
          l8files_install_if_ready() &&
          gOrigSetLaunchPersona == NULL &&
          method_getImplementation(class_getInstanceMethod(
              [L8TestBadHostConfig class], @selector(setLaunchPersona:))) == badBefore);

    [gStubLastLaunchPersona release];
    gStubLastLaunchPersona = nil;
    [cfg release];
    [enterprisePersona release];
    [kernelFallbackPersona release];
    [fallbackPersona release];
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
        test_persona_adoption_and_fpperform_flow();
        test_encoding_rejections_and_variants();
        test_deferred_framework_loading();
        test_minimal_persona_without_optional_selectors();
        test_kernel_persona_uuid_and_host_config_launch_persona();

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
