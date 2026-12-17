/* Public C ABI for Liter8's RootHide-compatible libroot.dylib shim.
 * Matches standard opa334/libroot symbols with zero jbserver dependency.
 */
#ifndef LITER8_LIBROOT_H
#define LITER8_LIBROOT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

const char *libroot_get_root_prefix(void);
const char *libroot_get_jbroot_prefix(void);
const char *libroot_get_boot_uuid(void);

const char *libroot_dyn_get_root_prefix(void);
const char *libroot_dyn_get_jbroot_prefix(void);
const char *libroot_dyn_get_boot_uuid(void);

char *libroot_dyn_jbroot_path(const char *path, char *buf);
char *libroot_dyn_rootfs_path(const char *path, char *buf);

#ifdef __cplusplus
}
#endif

#endif /* LITER8_LIBROOT_H */
