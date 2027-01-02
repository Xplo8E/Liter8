/*
 * Host unit tests for l8usermanager.dylib.
 * Compiled on macOS with -DLITER8_UM_TEST -fno-objc-arc -Wall -Wextra -Werror.
 */

#define LITER8_UM_TEST 1
#include "l8usermanager.m"

#include <assert.h>
#include <dirent.h>

static int gTestsRun = 0;

#define RUN_TEST(fn)                                                     \
    do {                                                                 \
        printf("RUN  %s\n", #fn);                                        \
        fn();                                                            \
        printf("PASS %s\n", #fn);                                        \
        gTestsRun++;                                                     \
    } while (0)

/* =========================================================================
 * Mock kernel / runtime state
 * ========================================================================= */

static bool gMockRealEphemeralReturn = false;
static const char *gLastRealEphemeralSubsys = NULL;

static bool mock_real_ephemeral_storage(const char *subsystem) {
    gLastRealEphemeralSubsys = subsystem;
    return gMockRealEphemeralReturn;
}

typedef struct {
    bool present;
    uid_t id;
    int32_t type;
    uid_t uid;
    gid_t gid;
    char name[256];
} mock_kpersona_slot_t;

static mock_kpersona_slot_t gMockKernelSlots[8];
static int gMockKernelAllocCount = 0;
static int gMockForcedInfoErrno = 0;
static int gMockForcedAllocErrno = 0;
static int gMockInfoCallCount = 0;
static uid_t gMockLastInfoID = 0;

static void mock_kernel_reset(void) {
    memset(gMockKernelSlots, 0, sizeof(gMockKernelSlots));
    gMockKernelAllocCount = 0;
    gMockForcedInfoErrno = 0;
    gMockForcedAllocErrno = 0;
    gMockInfoCallCount = 0;
    gMockLastInfoID = 0;
}

static void mock_kernel_seed(uid_t id, int32_t type, uid_t uid, gid_t gid,
                             const char *name) {
    for (size_t i = 0; i < sizeof(gMockKernelSlots) / sizeof(gMockKernelSlots[0]); i++) {
        if (!gMockKernelSlots[i].present || gMockKernelSlots[i].id == id) {
            gMockKernelSlots[i].present = true;
            gMockKernelSlots[i].id = id;
            gMockKernelSlots[i].type = type;
            gMockKernelSlots[i].uid = uid;
            gMockKernelSlots[i].gid = gid;
            strlcpy(gMockKernelSlots[i].name, name ? name : "",
                    sizeof(gMockKernelSlots[i].name));
            return;
        }
    }
    abort();
}

static int mock_kpersona_info(uid_t id, struct l8um_kpersona_info_v2 *info) {
    gMockInfoCallCount++;
    gMockLastInfoID = id;
    if (gMockForcedInfoErrno != 0) {
        errno = gMockForcedInfoErrno;
        return -1;
    }
    if (info == NULL || info->persona_info_version != L8UM_PERSONA_INFO_V2) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < sizeof(gMockKernelSlots) / sizeof(gMockKernelSlots[0]); i++) {
        if (gMockKernelSlots[i].present && gMockKernelSlots[i].id == id) {
            memset(info, 0, sizeof(*info));
            info->persona_info_version = L8UM_PERSONA_INFO_V2;
            info->persona_id = gMockKernelSlots[i].id;
            info->persona_type = gMockKernelSlots[i].type;
            info->persona_uid = gMockKernelSlots[i].uid;
            info->persona_gid = gMockKernelSlots[i].gid;
            info->persona_gmuid = gMockKernelSlots[i].uid;
            strlcpy(info->persona_name, gMockKernelSlots[i].name,
                    sizeof(info->persona_name));
            return 0;
        }
    }
    errno = ESRCH;
    return -1;
}

static int mock_kpersona_find_by_type(int persona_type, uid_t *id, size_t *idlen) {
    if (gMockForcedInfoErrno != 0) {
        errno = gMockForcedInfoErrno;
        return -1;
    }
    if (id == NULL || idlen == NULL) {
        errno = EINVAL;
        return -1;
    }
    size_t cap = *idlen;
    size_t found = 0;
    for (size_t i = 0; i < sizeof(gMockKernelSlots) / sizeof(gMockKernelSlots[0]); i++) {
        if (gMockKernelSlots[i].present &&
            gMockKernelSlots[i].type == persona_type) {
            if (found < cap) {
                id[found] = gMockKernelSlots[i].id;
            }
            found++;
        }
    }
    *idlen = found;
    if (found == 0) {
        errno = ESRCH;
        return -1;
    }
    return (int)found;
}

static int mock_kpersona_alloc(struct l8um_kpersona_info_v2 *info, uid_t *id) {
    if (gMockForcedAllocErrno != 0) {
        errno = gMockForcedAllocErrno;
        return -1;
    }
    if (info == NULL || info->persona_info_version != L8UM_PERSONA_INFO_V2 ||
        id == NULL) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < sizeof(gMockKernelSlots) / sizeof(gMockKernelSlots[0]); i++) {
        if (gMockKernelSlots[i].present &&
            gMockKernelSlots[i].id == info->persona_id) {
            errno = EEXIST;
            return -1;
        }
    }
    mock_kernel_seed(info->persona_id, info->persona_type, info->persona_uid,
                     info->persona_gid, info->persona_name);
    *id = info->persona_id;
    gMockKernelAllocCount++;
    return 0;
}

/* =========================================================================
 * Temp sandbox helpers
 * ========================================================================= */

static void remove_tree_recursive(const char *path) {
    if (path == NULL) return;
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d != NULL) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                    continue;
                }
                char child[PATH_MAX];
                snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                remove_tree_recursive(child);
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        unlink(path);
    }
}

typedef struct {
    char root[PATH_MAX];
    char usersession_path[PATH_MAX];
    char persona_path[PATH_MAX];
    char marker_path[PATH_MAX];
} test_sandbox_t;

static void reset_global_state(void) {
    atomic_store(&gInterposeArmed, false);
    atomic_store(&gSetupSucceeded, false);
    atomic_store(&gPersonalPersonaID, 0);
    atomic_store(&gAllowOsLog, false);
    atomic_store(&gDeferredLogFlushed, false);
    atomic_store(&gInterposeLoggedOnce, false);
    atomic_store(&gPersonaFallbackLoggedOnce, false);
    pthread_mutex_lock(&gLogBufLock);
    gDeferredLogCount = 0;
    memset(gDeferredLogIsError, 0, sizeof(gDeferredLogIsError));
    memset(gDeferredLogBufs, 0, sizeof(gDeferredLogBufs));
    pthread_mutex_unlock(&gLogBufLock);
    mock_kernel_reset();
    gMockRealEphemeralReturn = false;
    gLastRealEphemeralSubsys = NULL;

    memset(&gL8umTestOps, 0, sizeof(gL8umTestOps));
    gL8umTestOps.marker_expected_uid = geteuid();
    gL8umTestOps.skip_chown = (geteuid() != 0);
    gL8umTestOps.real_ephemeral_fn = mock_real_ephemeral_storage;
    gL8umTestOps.kpersona_info_fn = mock_kpersona_info;
    gL8umTestOps.kpersona_alloc_fn = mock_kpersona_alloc;
    gL8umTestOps.kpersona_find_by_type_fn = mock_kpersona_find_by_type;
}

static test_sandbox_t make_sandbox(void) {
    test_sandbox_t sb;
    memset(&sb, 0, sizeof(sb));
    char tmpl[] = "/tmp/l8um_test_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    strlcpy(sb.root, dir, sizeof(sb.root));
    snprintf(sb.usersession_path, sizeof(sb.usersession_path), "%s/usersession.kb", sb.root);
    snprintf(sb.persona_path, sizeof(sb.persona_path), "%s/persona.kb", sb.root);
    snprintf(sb.marker_path, sizeof(sb.marker_path), "%s/.liter8-usermanager", sb.root);
    gL8umTestOps.usersession_path_override = sb.usersession_path;
    gL8umTestOps.persona_path_override = sb.persona_path;
    gL8umTestOps.marker_path_override = sb.marker_path;
    return sb;
}

static NSData *encode_bplist_strict(id obj) {
    NSError *err = nil;
    NSData *d = [NSPropertyListSerialization dataWithPropertyList:obj
                                                           format:NSPropertyListBinaryFormat_v1_0
                                                          options:0
                                                            error:&err];
    assert(d != nil && err == nil);
    return d;
}

static void write_file_bytes(const char *path, NSData *data, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    assert(fd >= 0);
    ssize_t wr = write(fd, [data bytes], [data length]);
    assert(wr == (ssize_t)[data length]);
    assert(fchmod(fd, mode) == 0);
    close(fd);
}

static void write_valid_usersession(const char *path, NSString *oduuid,
                                    uint32_t uid, uint32_t gid,
                                    NSString *homeDir) {
    NSDictionary *entry = @{
        @"MKBUserSessionUUID": oduuid,
        @"MKBUserSessionID": @(uid),
        @"MKBUserSessionGroupID": @(gid),
        @"MKBUserSessionLibinfoHomeDir": homeDir,
        @"MKBUserSessionType": @(1U),
    };
    NSData *blob = encode_bplist_strict(@[entry]);
    NSDictionary *outer = @{
        @"NUMENT": @(1U),
        @"BLOB": blob,
    };
    write_file_bytes(path, encode_bplist_strict(outer), 0600);
}

static NSDictionary *make_stock_persona_kb(uint64_t genID,
                                           NSData **outSystemBucketRaw) {
    NSArray *sysEntries = @[
        @{
            @"UserPersonaType": @(3U),
            @"UserPersonaID": @(99U),
            @"UserPersonaUniqueString": @"99999999-0000-0000-0000-000000000099",
            @"UserPersonaNickName": @"System",
        },
        @{
            @"UserPersonaType": @(5U),
            @"UserPersonaID": @(199U),
            @"UserPersonaUniqueString": @"19919999-0000-0000-0000-000000000199",
            @"UserPersonaNickName": @"Default",
        },
    ];
    NSData *sysBlob = encode_bplist_strict(sysEntries);
    NSData *sysBucket = encode_bplist_strict(@{
        @"NUMENT": @(2U),
        @"BLOB": sysBlob,
    });
    if (outSystemBucketRaw != NULL) {
        *outSystemBucketRaw = [[sysBucket retain] autorelease];
    }
    return @{
        @"UsePersonaManifestVersion": @(1U),
        @"UsePersonaGenerationID": @(genID),
        @"UserPersonaDictionary": @{
            L8UM_SYSTEM_USER_UUID: sysBucket,
        },
    };
}

static bool dir_has_prefix(const char *dirPath, const char *prefix) {
    DIR *d = opendir(dirPath);
    assert(d != NULL);
    bool found = false;
    struct dirent *ent;
    size_t plen = strlen(prefix);
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, prefix, plen) == 0) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

/* =========================================================================
 * Test cases
 * ========================================================================= */

static void test_persona_kb_ensure_preserves_99_199_atomic_and_idempotent(void) {
    @autoreleasepool {
        reset_global_state();
        test_sandbox_t sb = make_sandbox();
        NSString *fgUUID = @"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
        write_valid_usersession(sb.usersession_path, fgUUID, 501U, 501U, @"/var/mobile");

        NSData *origSysBucket = nil;
        NSDictionary *stockRoot = make_stock_persona_kb(4ULL, &origSysBucket);
        write_file_bytes(sb.persona_path, encode_bplist_strict(stockRoot), 0600);

        /* Run 1: must insert uid 501 type 0 (id=1000), preserve 99/199 raw bucket, alloc kernel. */
        bool ok = l8um_ensure_personal_persona_and_kernel(true);
        assert(ok);
        assert(!atomic_load(&gAllowOsLog));
        pthread_mutex_lock(&gLogBufLock);
        assert(gDeferredLogCount >= 2);
        pthread_mutex_unlock(&gLogBufLock);
        assert(gMockKernelAllocCount == 3);
        assert(!dir_has_prefix(sb.root, ".persona.kb.tmp."));
        assert(!dir_has_prefix(sb.root, "persona.kb.tmp."));

        struct stat st;
        assert(lstat(sb.persona_path, &st) == 0);
        assert(S_ISREG(st.st_mode));
        assert((st.st_mode & 0777) == 0600);

        NSData *written1 = [NSData dataWithContentsOfFile:
            [NSString stringWithUTF8String:sb.persona_path]];
        NSDictionary *parsedRoot = l8um_decode_bplist(written1, [NSDictionary class]);
        assert(parsedRoot != nil);
        assert([[parsedRoot objectForKey:@"UsePersonaManifestVersion"] unsignedIntValue] == 1U);
        assert([[parsedRoot objectForKey:@"UsePersonaGenerationID"] unsignedLongLongValue] == 5ULL);

        NSDictionary *uDict = [parsedRoot objectForKey:@"UserPersonaDictionary"];
        assert(uDict != nil);
        /* Preserved raw bytes for FFFFFFFF-... containing 99 & 199. */
        NSData *sysRawAfter = [uDict objectForKey:L8UM_SYSTEM_USER_UUID];
        assert([sysRawAfter isEqualToData:origSysBucket]);

        /* Verify triple-nested bplist for uid 501 bucket. */
        NSData *fgOuterData = [uDict objectForKey:fgUUID];
        NSDictionary *fgOuter = l8um_decode_bplist(fgOuterData, [NSDictionary class]);
        assert(fgOuter != nil);
        assert([[fgOuter objectForKey:@"NUMENT"] unsignedIntValue] == 1U);
        NSArray *fgBlob = l8um_decode_bplist([fgOuter objectForKey:@"BLOB"], [NSArray class]);
        assert([fgBlob count] == 1U);
        NSDictionary *ent = [fgBlob objectAtIndex:0];
        assert([[ent objectForKey:@"UserPersonaType"] unsignedIntValue] == 0U);
        assert([[ent objectForKey:@"UserPersonaID"] unsignedIntValue] == 1000U);
        assert([[ent objectForKey:@"UserPersonaNickName"] isEqualToString:@"Personal"]);
        NSString *uStr = [ent objectForKey:@"UserPersonaUniqueString"];
        assert(uStr != nil && [uStr length] == 36);

        /* Verify XNU kernel persona 1000 readback. */
        struct l8um_kpersona_info_v2 kinfo;
        memset(&kinfo, 0, sizeof(kinfo));
        kinfo.persona_info_version = L8UM_PERSONA_INFO_V2;
        assert(mock_kpersona_info(1000U, &kinfo) == 0);
        assert(kinfo.persona_type == L8UM_PERSONA_DEFAULT);
        assert(kinfo.persona_uid == 501U);
        assert(kinfo.persona_gid == 501U);
        assert(strcasecmp(kinfo.persona_name, [uStr UTF8String]) == 0);

        /* Run 2: completely idempotent (no rewrite, generation unchanged, no new kpersona_alloc). */
        ok = l8um_ensure_personal_persona_and_kernel(true);
        assert(ok);
        assert(gMockKernelAllocCount == 3);
        NSData *written2 = [NSData dataWithContentsOfFile:
            [NSString stringWithUTF8String:sb.persona_path]];
        assert([written2 isEqualToData:written1]);

        /* Recorded personal persona ID check (also keeps os_log deferred). */
        assert(atomic_load(&gPersonalPersonaID) == 1000U);
        assert(!atomic_load(&gAllowOsLog));

        remove_tree_recursive(sb.root);
    }
}

static void test_persona_kb_created_from_scratch_when_missing(void) {
    @autoreleasepool {
        reset_global_state();
        test_sandbox_t sb = make_sandbox();
        write_valid_usersession(sb.usersession_path,
                                @"11111111-1111-1111-1111-111111111111",
                                501U, 501U, @"/var/mobile");
        assert(l8um_ensure_personal_persona_and_kernel(true));
        NSData *written = [NSData dataWithContentsOfFile:
            [NSString stringWithUTF8String:sb.persona_path]];
        NSDictionary *root = l8um_decode_bplist(written, [NSDictionary class]);
        assert([[root objectForKey:@"UsePersonaGenerationID"] unsignedLongLongValue] == 1ULL);
        assert([[root objectForKey:@"UsePersonaManifestVersion"] unsignedIntValue] == 1U);
        assert(gMockKernelAllocCount == 3);
        remove_tree_recursive(sb.root);
    }
}

static void test_persona_kb_collision_avoidance(void) {
    @autoreleasepool {
        /* Case A: id=1000 already used in another persona.kb bucket AND 1001 already occupied in XNU -> must choose 1002. */
        reset_global_state();
        test_sandbox_t sb = make_sandbox();
        write_valid_usersession(sb.usersession_path,
                                @"22222222-2222-2222-2222-222222222222",
                                501U, 501U, @"/var/mobile");

        NSData *otherBlob = encode_bplist_strict(@[
            @{
                @"UserPersonaType": @(2U),
                @"UserPersonaID": @(1000U),
                @"UserPersonaUniqueString": @"10001000-0000-0000-0000-000000001000",
                @"UserPersonaNickName": @"Enterprise",
            }
        ]);
        NSData *otherBucket = encode_bplist_strict(@{@"NUMENT": @(1), @"BLOB": otherBlob});
        NSDictionary *root = @{
            @"UsePersonaManifestVersion": @(1U),
            @"UsePersonaGenerationID": @(2U),
            @"UserPersonaDictionary": @{@"OTHER-USER-UUID": otherBucket},
        };
        write_file_bytes(sb.persona_path, encode_bplist_strict(root), 0600);

        /* Seed conflicting XNU kernel persona at 1001 (different UUID, type=5 uid=501 -> must still skip!). */
        mock_kernel_seed(1001U, L8UM_PERSONA_DEFAULT, 501U, 501U,
                         "DEADDEAD-0000-0000-0000-000000001001");

        assert(l8um_ensure_personal_persona_and_kernel(true));
        assert(atomic_load(&gPersonalPersonaID) == 1002U);
        assert(gMockKernelAllocCount == 3);

        struct l8um_kpersona_info_v2 kinfo;
        memset(&kinfo, 0, sizeof(kinfo));
        kinfo.persona_info_version = L8UM_PERSONA_INFO_V2;
        assert(mock_kpersona_info(1002U, &kinfo) == 0);
        assert(kinfo.persona_type == L8UM_PERSONA_DEFAULT);
        assert(kinfo.persona_uid == 501U);

        /* Case B: kpersona_info returning EPERM fails closed immediately without spinning or writing. */
        reset_global_state();
        test_sandbox_t sb2 = make_sandbox();
        write_valid_usersession(sb2.usersession_path,
                                @"33333333-3333-3333-3333-333333333333",
                                501U, 501U, @"/var/mobile");
        gMockForcedInfoErrno = EPERM;
        assert(!l8um_ensure_personal_persona_and_kernel(true));
        struct stat st;
        assert(lstat(sb2.persona_path, &st) != 0 && errno == ENOENT);

        remove_tree_recursive(sb.root);
        remove_tree_recursive(sb2.root);
    }
}

static void test_fail_closed_on_malformed_usersession_and_persona(void) {
    @autoreleasepool {
        /* 1. Missing usersession.kb */
        reset_global_state();
        test_sandbox_t sb = make_sandbox();
        assert(!l8um_ensure_personal_persona_and_kernel(true));
        struct stat st;
        assert(lstat(sb.persona_path, &st) != 0 && errno == ENOENT);

        /* 2. Malformed usersession.kb bytes */
        NSData *garbage = [@"not a binary plist" dataUsingEncoding:NSUTF8StringEncoding];
        write_file_bytes(sb.usersession_path, garbage, 0600);
        assert(!l8um_ensure_personal_persona_and_kernel(true));

        /* 3. Valid top-level dict without valid array BLOB in usersession.kb */
        write_file_bytes(sb.usersession_path, encode_bplist_strict(@{@"foo": @"bar"}), 0600);
        assert(!l8um_ensure_personal_persona_and_kernel(true));

        /* 3b. Valid top-level array (not dict) or dict whose BLOB encodes a dict, not array */
        write_file_bytes(sb.usersession_path, encode_bplist_strict(@[@{@"MKBUserSessionID": @(501U)}]), 0600);
        assert(!l8um_ensure_personal_persona_and_kernel(true));
        write_file_bytes(sb.usersession_path,
                         encode_bplist_strict(@{@"NUMENT": @(1U), @"BLOB": encode_bplist_strict(@{@"bad": @(1)})}),
                         0600);
        assert(!l8um_ensure_personal_persona_and_kernel(true));

        /* 4. Valid array in usersession.kb but missing uid 501 */
        write_valid_usersession(sb.usersession_path,
                                @"00000000-0000-0000-0000-000000000000",
                                0U, 0U, @"/var/root");
        assert(!l8um_ensure_personal_persona_and_kernel(true));

        /* 5. Corrupt existing persona.kb must NOT be overwritten even when usersession.kb is valid */
        write_valid_usersession(sb.usersession_path,
                                @"44444444-4444-4444-4444-444444444444",
                                501U, 501U, @"/var/mobile");
        write_file_bytes(sb.persona_path, garbage, 0600);
        assert(!l8um_ensure_personal_persona_and_kernel(true));
        NSData *afterCorrupt = [NSData dataWithContentsOfFile:
            [NSString stringWithUTF8String:sb.persona_path]];
        assert([afterCorrupt isEqualToData:garbage]);

        /* 6. Unsupported UsePersonaManifestVersion = 2 must fail closed without overwrite */
        NSDictionary *futureRoot = @{
            @"UsePersonaManifestVersion": @(2U),
            @"UsePersonaGenerationID": @(1U),
            @"UserPersonaDictionary": @{},
        };
        NSData *futureData = encode_bplist_strict(futureRoot);
        write_file_bytes(sb.persona_path, futureData, 0600);
        assert(!l8um_ensure_personal_persona_and_kernel(true));
        NSData *afterFuture = [NSData dataWithContentsOfFile:
            [NSString stringWithUTF8String:sb.persona_path]];
        assert([afterFuture isEqualToData:futureData]);

        /* 7. Symlink persona.kb rejected via O_NOFOLLOW */
        char targetPath[PATH_MAX];
        snprintf(targetPath, sizeof(targetPath), "%s/real_target.kb", sb.root);
        write_file_bytes(targetPath, encode_bplist_strict(@{}), 0600);
        unlink(sb.persona_path);
        assert(symlink(targetPath, sb.persona_path) == 0);
        assert(!l8um_ensure_personal_persona_and_kernel(true));

        /* 8. Kernel conflict with existing persona.kb id=1000 fails closed */
        unlink(sb.persona_path);
        write_file_bytes(sb.persona_path,
                         encode_bplist_strict(make_stock_persona_kb(1ULL, NULL)), 0600);
        /* Seed persona.kb first cleanly, then reset kernel to a conflicting persona at 1000. */
        assert(l8um_ensure_personal_persona_and_kernel(true));
        mock_kernel_reset();
        mock_kernel_seed(1000U, 2 /* ENTERPRISE */, 501U, 501U, "CONFLICT");
        assert(!l8um_ensure_personal_persona_and_kernel(true));

        remove_tree_recursive(sb.root);
    }
}

static void test_usersession_kb_file_guard(void) {
    @autoreleasepool {
        reset_global_state();
        test_sandbox_t sb = make_sandbox();
        NSString *fgUUID = @"55555555-5555-5555-5555-555555555555";
        write_valid_usersession(sb.usersession_path, fgUUID, 501U, 501U, @"/var/mobile");

        /* Positive: 0600 and the live device's 0644 root:wheel must both be accepted. */
        assert(l8um_ensure_personal_persona_and_kernel(true));
        assert(atomic_load(&gPersonalPersonaID) == 1000U);
        assert(chmod(sb.usersession_path, 0644) == 0);
        assert(l8um_ensure_personal_persona_and_kernel(true));

        /* Negative: group/world writable, symlink, directory, wrong owner. */
        mode_t rejected[] = {0666, 0664, 0620, 0602};
        for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
            assert(chmod(sb.usersession_path, rejected[i]) == 0);
            assert(!l8um_ensure_personal_persona_and_kernel(true));
        }
        assert(chmod(sb.usersession_path, 0644) == 0);

        char symlinkPath[PATH_MAX];
        snprintf(symlinkPath, sizeof(symlinkPath), "%s/usersession.symlink", sb.root);
        assert(symlink(sb.usersession_path, symlinkPath) == 0);
        gL8umTestOps.usersession_path_override = symlinkPath;
        assert(!l8um_ensure_personal_persona_and_kernel(true));

        char dirPath[PATH_MAX];
        snprintf(dirPath, sizeof(dirPath), "%s/usersession.dir", sb.root);
        assert(mkdir(dirPath, 0700) == 0);
        gL8umTestOps.usersession_path_override = dirPath;
        assert(!l8um_ensure_personal_persona_and_kernel(true));

        gL8umTestOps.usersession_path_override = sb.usersession_path;
        gL8umTestOps.marker_expected_uid = geteuid() + 1;
        assert(!l8um_ensure_personal_persona_and_kernel(true));
        gL8umTestOps.marker_expected_uid = geteuid();
        assert(l8um_ensure_personal_persona_and_kernel(true));

        remove_tree_recursive(sb.root);
    }
}

static void test_read_regular_file_rejects_fifo_without_blocking(void) {
    @autoreleasepool {
        reset_global_state();
        test_sandbox_t sb = make_sandbox();
        char fifoPath[PATH_MAX];
        snprintf(fifoPath, sizeof(fifoPath), "%s/usersession.fifo", sb.root);
        assert(mkfifo(fifoPath, 0600) == 0);

        /* alarm() guard: a blocking open() terminates the test instead of hanging. */
        alarm(5);
        int err = 0;
        NSData *data = l8um_read_regular_file(fifoPath, &err);
        alarm(0);
        assert(data == nil);
        assert(err == EFTYPE);

        /* Full setup path with a FIFO usersession.kb must fail closed without writing persona.kb. */
        gL8umTestOps.usersession_path_override = fifoPath;
        alarm(5);
        bool ok = l8um_ensure_personal_persona_and_kernel(true);
        alarm(0);
        assert(!ok);
        struct stat st;
        assert(lstat(sb.persona_path, &st) != 0 && errno == ENOENT);

        remove_tree_recursive(sb.root);
    }
}

static void test_three_layer_gates_and_interpose(void) {
    @autoreleasepool {
        reset_global_state();
        test_sandbox_t sb = make_sandbox();
        gMockRealEphemeralReturn = true;

        /* Layer 1: progname */
        gL8umTestOps.progname_override = "fileproviderd";
        assert(!l8um_progname_allows_activation());
        gL8umTestOps.progname_override = "usermanagerd.evil";
        assert(!l8um_progname_allows_activation());
        gL8umTestOps.progname_override = "usermanagerd";
        assert(l8um_progname_allows_activation());

        /* Layer 2: argv --init / --switch rejection */
        char *argvNormal[] = {"/usr/libexec/usermanagerd", "-t", "15", NULL};
        char *argvInit[] = {"/usr/libexec/usermanagerd", "--init", NULL};
        char *argvSwitch[] = {"/usr/libexec/usermanagerd", "--switch", NULL};
        assert(l8um_argv_allows_activation(3, argvNormal));
        assert(!l8um_argv_allows_activation(2, argvInit));
        assert(!l8um_argv_allows_activation(2, argvSwitch));

        /* Layer 3: lstat marker validation */
        assert(!l8um_validate_marker_at_path(sb.marker_path)); /* missing */

        write_file_bytes(sb.marker_path, [@"" dataUsingEncoding:NSUTF8StringEncoding], 0600);
        assert(l8um_validate_marker_at_path(sb.marker_path)); /* valid 0600 owned */

        assert(chmod(sb.marker_path, 0620) == 0);
        assert(!l8um_validate_marker_at_path(sb.marker_path)); /* group-writable rejected */

        assert(chmod(sb.marker_path, 0602) == 0);
        assert(!l8um_validate_marker_at_path(sb.marker_path)); /* world-writable rejected */

        assert(chmod(sb.marker_path, 0600) == 0);
        gL8umTestOps.marker_expected_uid = geteuid() + 1;
        assert(!l8um_validate_marker_at_path(sb.marker_path)); /* wrong owner rejected */
        gL8umTestOps.marker_expected_uid = geteuid();

        char symlinkMarker[PATH_MAX];
        snprintf(symlinkMarker, sizeof(symlinkMarker), "%s/symlink_marker", sb.root);
        assert(symlink(sb.marker_path, symlinkMarker) == 0);
        assert(!l8um_validate_marker_at_path(symlinkMarker)); /* symlink rejected */

        /* Directory rejected */
        char dirMarker[PATH_MAX];
        snprintf(dirMarker, sizeof(dirMarker), "%s/dir_marker", sb.root);
        assert(mkdir(dirMarker, 0700) == 0);
        assert(!l8um_validate_marker_at_path(dirMarker));

        /* Interpose gate combinations */
        gL8umTestOps.argc_override = 3;
        gL8umTestOps.argv_override = argvNormal;
        atomic_store(&gInterposeArmed, true);
        atomic_store(&gSetupSucceeded, true);

        /* Armed + valid + setup succeeded + keybagd + real=true -> flipped to false! */
        assert(!atomic_load(&gAllowOsLog));
        assert(l8usermanager_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd") == false);
        assert(atomic_load(&gAllowOsLog));
        /* Unrelated subsystem untouched! */
        assert(l8usermanager_os_variant_uses_ephemeral_storage("com.apple.security") == true);
        assert(l8usermanager_os_variant_uses_ephemeral_storage(NULL) == true);

        /* real == false always stays false */
        gMockRealEphemeralReturn = false;
        assert(l8usermanager_os_variant_uses_ephemeral_storage("com.apple.security") == false);
        assert(l8usermanager_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd") == false);
        gMockRealEphemeralReturn = true;

        /* Missing marker -> real=true untouched */
        unlink(sb.marker_path);
        assert(l8usermanager_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd") == true);
        write_file_bytes(sb.marker_path, [@"" dataUsingEncoding:NSUTF8StringEncoding], 0600);

        /* --init / --switch -> real=true untouched */
        gL8umTestOps.argc_override = 2;
        gL8umTestOps.argv_override = argvInit;
        assert(l8usermanager_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd") == true);
        gL8umTestOps.argv_override = argvSwitch;
        assert(l8usermanager_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd") == true);
        gL8umTestOps.argc_override = 3;
        gL8umTestOps.argv_override = argvNormal;

        /* Setup failed -> real=true untouched */
        atomic_store(&gSetupSucceeded, false);
        assert(l8usermanager_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd") == true);
        atomic_store(&gSetupSucceeded, true);

        /* Not armed -> real=true untouched */
        atomic_store(&gInterposeArmed, false);
        assert(l8usermanager_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd") == true);

        remove_tree_recursive(sb.root);
    }
}

static void test_kpersona_info_interpose_fallback_and_guards(void) {
    @autoreleasepool {
        reset_global_state();
        test_sandbox_t sb = make_sandbox();
        char *argvNormal[] = {"/usr/libexec/usermanagerd", "-t", "15", NULL};
        char *argvInit[] = {"/usr/libexec/usermanagerd", "--init", NULL};
        char *argvSwitch[] = {"/usr/libexec/usermanagerd", "--switch", NULL};
        gL8umTestOps.progname_override = "usermanagerd";
        gL8umTestOps.argc_override = 3;
        gL8umTestOps.argv_override = argvNormal;

        mock_kernel_seed(99U, 3, 0U, 0U, "SYSTEM");
        mock_kernel_seed(1000U, L8UM_PERSONA_DEFAULT, L8UM_FOREGROUND_UID,
                         L8UM_FOREGROUND_UID, "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE");

        struct l8um_kpersona_info_v2 info;
        memset(&info, 0, sizeof(info));
        info.persona_info_version = L8UM_PERSONA_INFO_V2;

        /* Marker absent + armed -> ESRCH untouched, no fallback call. */
        atomic_store(&gInterposeArmed, true);
        atomic_store(&gSetupSucceeded, true);
        atomic_store(&gPersonalPersonaID, 1000U);
        gMockInfoCallCount = 0;
        errno = 0;
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1);
        assert(errno == ESRCH && gMockInfoCallCount == 1);

        write_file_bytes(sb.marker_path, [@"" dataUsingEncoding:NSUTF8StringEncoding], 0600);

        /* Armed + valid marker + ESRCH + PERSONA_ID_NONE -> returns real persona 1000 without enabling os_log. */
        assert(!atomic_load(&gAllowOsLog));
        gMockInfoCallCount = 0;
        memset(&info, 0, sizeof(info));
        info.persona_info_version = L8UM_PERSONA_INFO_V2;
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == 0);
        assert(gMockInfoCallCount == 2);
        assert(info.persona_id == 1000U && info.persona_type == L8UM_PERSONA_DEFAULT);
        assert(info.persona_uid == L8UM_FOREGROUND_UID);
        assert(strcasecmp(info.persona_name, "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE") == 0);
        assert(!atomic_load(&gAllowOsLog));

        /* Specific IDs always pass straight through (no fallback). */
        gMockInfoCallCount = 0;
        memset(&info, 0, sizeof(info));
        info.persona_info_version = L8UM_PERSONA_INFO_V2;
        assert(l8um_interpose_kpersona_info(99U, &info) == 0 && info.persona_id == 99U);
        assert(gMockInfoCallCount == 1);
        gMockInfoCallCount = 0;
        assert(l8um_interpose_kpersona_info(1000U, &info) == 0 && info.persona_id == 1000U);
        assert(gMockInfoCallCount == 1);
        gMockInfoCallCount = 0;
        errno = 0;
        assert(l8um_interpose_kpersona_info(1001U, &info) == -1 && errno == ESRCH);
        assert(gMockInfoCallCount == 1);

        /* Non-ESRCH error, NULL info, and non-v2 struct pass through with errno preserved. */
        gMockForcedInfoErrno = EPERM;
        gMockInfoCallCount = 0;
        errno = 0;
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1);
        assert(errno == EPERM && gMockInfoCallCount == 1);
        gMockForcedInfoErrno = ESRCH;
        gMockInfoCallCount = 0;
        errno = 0;
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, NULL) == -1);
        assert(errno == ESRCH && gMockInfoCallCount == 1);
        info.persona_info_version = 1U;
        gMockInfoCallCount = 0;
        errno = 0;
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1);
        assert(errno == ESRCH && gMockInfoCallCount == 1);
        info.persona_info_version = L8UM_PERSONA_INFO_V2;
        gMockForcedInfoErrno = 0;

        /* --init / --switch / unarmed / setup failed / id==0 / id==UINT32_MAX fail closed. */
        gL8umTestOps.argc_override = 2;
        gL8umTestOps.argv_override = argvInit;
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1 && errno == ESRCH);
        gL8umTestOps.argv_override = argvSwitch;
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1 && errno == ESRCH);
        gL8umTestOps.argc_override = 3;
        gL8umTestOps.argv_override = argvNormal;
        atomic_store(&gInterposeArmed, false);
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1 && errno == ESRCH);
        atomic_store(&gInterposeArmed, true);
        atomic_store(&gSetupSucceeded, false);
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1 && errno == ESRCH);
        atomic_store(&gSetupSucceeded, true);
        atomic_store(&gPersonalPersonaID, 0U);
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1 && errno == ESRCH);
        atomic_store(&gPersonalPersonaID, UINT32_MAX);
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1 && errno == ESRCH);

        /* Conflicting metadata at personal persona slot (wrong type/uid) fails closed. */
        atomic_store(&gPersonalPersonaID, 1000U);
        mock_kernel_seed(1000U, 2, L8UM_FOREGROUND_UID, L8UM_FOREGROUND_UID, "CONFLICT");
        errno = 0;
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1 && errno == ESRCH);
        mock_kernel_seed(1000U, L8UM_PERSONA_DEFAULT, 0U, 0U, "WRONGUID");
        errno = 0;
        assert(l8um_interpose_kpersona_info((uid_t)UINT32_MAX, &info) == -1 && errno == ESRCH);

        remove_tree_recursive(sb.root);
    }
}

static void test_system_personas_allocated_idempotent_and_best_effort(void) {
    @autoreleasepool {
        reset_global_state();
        test_sandbox_t sb = make_sandbox();
        write_valid_usersession(sb.usersession_path,
                                @"77777777-7777-7777-7777-777777777777",
                                501U, 501U, @"/var/mobile");
        NSData *origSysBucket = nil;
        write_file_bytes(sb.persona_path,
                         encode_bplist_strict(make_stock_persona_kb(1ULL, &origSysBucket)), 0600);
        /* Seed unrelated uid=0 type=4 persona at 200 to prove we skip it and require uid=501. */
        mock_kernel_seed(200U, L8UM_PERSONA_SYSTEM, 0U, 0U, "System0");

        assert(l8um_ensure_personal_persona_and_kernel(true));
        assert(gMockKernelAllocCount == 3);

        struct l8um_kpersona_info_v2 kinfo;
        memset(&kinfo, 0, sizeof(kinfo));
        kinfo.persona_info_version = L8UM_PERSONA_INFO_V2;
        assert(mock_kpersona_info(201U, &kinfo) == 0);
        assert(kinfo.persona_type == L8UM_PERSONA_SYSTEM && kinfo.persona_uid == 501U);

        memset(&kinfo, 0, sizeof(kinfo));
        kinfo.persona_info_version = L8UM_PERSONA_INFO_V2;
        assert(mock_kpersona_info(202U, &kinfo) == 0);
        assert(kinfo.persona_type == L8UM_PERSONA_SYSTEM_PROXY && kinfo.persona_uid == 501U);

        /* Idempotent second run allocates nothing new and leaves persona.kb untouched. */
        assert(l8um_ensure_personal_persona_and_kernel(true));
        assert(gMockKernelAllocCount == 3);
        NSData *pData = [NSData dataWithContentsOfFile:
            [NSString stringWithUTF8String:sb.persona_path]];
        NSDictionary *root = l8um_decode_bplist(pData, [NSDictionary class]);
        assert([[[root objectForKey:@"UserPersonaDictionary"] objectForKey:L8UM_SYSTEM_USER_UUID]
                isEqualToData:origSysBucket]);

        /* Existing matching type=4/6 with different IDs are reused without new allocs. */
        reset_global_state();
        gL8umTestOps.usersession_path_override = sb.usersession_path;
        gL8umTestOps.persona_path_override = sb.persona_path;
        gL8umTestOps.marker_path_override = sb.marker_path;
        write_valid_usersession(sb.usersession_path,
                                @"77777777-7777-7777-7777-777777777777",
                                501U, 501U, @"/var/mobile");
        mock_kernel_seed(197U, L8UM_PERSONA_SYSTEM, 501U, 501U, "System501");
        mock_kernel_seed(199U, L8UM_PERSONA_SYSTEM_PROXY, 501U, 501U, "Proxy501");
        assert(l8um_ensure_personal_persona_and_kernel(true));
        assert(gMockKernelAllocCount == 1); /* Only personal 1000 allocated! */

        /* kpersona_alloc failure on system personas is best-effort and does not abort personal 1000. */
        reset_global_state();
        gL8umTestOps.usersession_path_override = sb.usersession_path;
        gL8umTestOps.persona_path_override = sb.persona_path;
        gL8umTestOps.marker_path_override = sb.marker_path;
        write_valid_usersession(sb.usersession_path,
                                @"77777777-7777-7777-7777-777777777777",
                                501U, 501U, @"/var/mobile");
        /* Pre-seed personal 1000 so personal succeeds even with forced alloc failure for 4/6. */
        assert(l8um_ensure_personal_persona_and_kernel(true));
        uid_t pID = atomic_load(&gPersonalPersonaID);
        mock_kernel_reset();
        NSData *pRead = [NSData dataWithContentsOfFile:
            [NSString stringWithUTF8String:sb.persona_path]];
        NSDictionary *pRoot = l8um_decode_bplist(pRead, [NSDictionary class]);
        NSData *bucket = [[pRoot objectForKey:@"UserPersonaDictionary"]
                          objectForKey:@"77777777-7777-7777-7777-777777777777"];
        NSArray *ents = l8um_decode_bplist(
            [l8um_decode_bplist(bucket, [NSDictionary class]) objectForKey:@"BLOB"],
            [NSArray class]);
        NSString *pUUID = [[ents objectAtIndex:0] objectForKey:@"UserPersonaUniqueString"];
        mock_kernel_seed(pID, L8UM_PERSONA_DEFAULT, 501U, 501U, [pUUID UTF8String]);
        gMockForcedAllocErrno = EPERM;
        assert(l8um_ensure_personal_persona_and_kernel(true));
        assert(atomic_load(&gPersonalPersonaID) == pID);

        remove_tree_recursive(sb.root);
    }
}

int main(void) {
    RUN_TEST(test_persona_kb_ensure_preserves_99_199_atomic_and_idempotent);
    RUN_TEST(test_persona_kb_created_from_scratch_when_missing);
    RUN_TEST(test_persona_kb_collision_avoidance);
    RUN_TEST(test_fail_closed_on_malformed_usersession_and_persona);
    RUN_TEST(test_usersession_kb_file_guard);
    RUN_TEST(test_read_regular_file_rejects_fifo_without_blocking);
    RUN_TEST(test_three_layer_gates_and_interpose);
    RUN_TEST(test_kpersona_info_interpose_fallback_and_guards);
    RUN_TEST(test_system_personas_allocated_idempotent_and_best_effort);
    printf("ALL %d l8usermanager host tests PASSED\n", gTestsRun);
    return 0;
}
