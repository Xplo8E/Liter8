// Research-only, read-only IORegistry lookup for the exact 24C101 SEP study.
// Emit the 48 property bytes to stdout; the host compares them privately.

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    io_registry_entry_t chosen = IORegistryEntryFromPath(
        kIOMainPortDefault, "IODeviceTree:/chosen");
    if (chosen == MACH_PORT_NULL) {
        fputs("chosen entry unavailable\n", stderr);
        return 2;
    }

    CFTypeRef property = IORegistryEntryCreateCFProperty(
        chosen, CFSTR("boot-manifest-hash"), kCFAllocatorDefault, 0);
    IOObjectRelease(chosen);
    if (property == NULL) {
        fputs("boot-manifest-hash unavailable\n", stderr);
        return 3;
    }
    if (CFGetTypeID(property) != CFDataGetTypeID() ||
        CFDataGetLength((CFDataRef)property) != 48) {
        fputs("boot-manifest-hash has unexpected type or length\n", stderr);
        CFRelease(property);
        return 4;
    }

    const UInt8 *bytes = CFDataGetBytePtr((CFDataRef)property);
    size_t remaining = 48;
    while (remaining != 0) {
        ssize_t written = write(STDOUT_FILENO, bytes, remaining);
        if (written <= 0) {
            fputs("boot-manifest-hash write failed\n", stderr);
            CFRelease(property);
            return 5;
        }
        bytes += written;
        remaining -= (size_t)written;
    }

    CFRelease(property);
    return 0;
}
