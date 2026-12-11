/*
 * Optional foreground workaround for #50. Ask powerd to defer system
 * idle sleep for this process's lifetime. Display sleep stays enabled.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* The iPhoneOS SDK does not ship IOPMLib.h. These are the two IOKit
 * declarations we use. kIOPMAssertionLevelOn is 255 in IOPMLib. */
typedef uint32_t IOPMAssertionID;
enum { kIOPMAssertionLevelOn = 255 };
extern int IOPMAssertionCreateWithName(CFStringRef, uint32_t, CFStringRef, IOPMAssertionID *);
extern int IOPMAssertionRelease(IOPMAssertionID);

int main(void)
{
    /* Block before acquiring so a stop between acquisition and sigwait
     * is pending, and never call IOKit from a signal handler. */
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGINT);
    sigaddset(&stop, SIGTERM);
    sigaddset(&stop, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &stop, NULL) != 0) {
        perror("sigprocmask");
        return 1;
    }

    IOPMAssertionID id = 0;
    int result = IOPMAssertionCreateWithName(CFSTR("PreventUserIdleSystemSleep"),
        kIOPMAssertionLevelOn, CFSTR("Liter8 idle sleep workaround (#50)"), &id);
    if (result != 0 || !id) {
        fprintf(stderr, "Cannot defer idle sleep (0x%08x, id=%u)\n",
                (unsigned)result, (unsigned)id);
        return 1;
    }

    puts("Idle sleep assertion active. Battery use may increase. Reconnect USB before stopping.");
    fflush(stdout);
    int signo;
    int error = sigwait(&stop, &signo);
    if (error != 0)
        fprintf(stderr, "sigwait: %s\n", strerror(error));
    result = IOPMAssertionRelease(id);
    if (result != 0)
        fprintf(stderr, "Cannot release idle sleep assertion (0x%08x)\n", (unsigned)result);
    return error != 0 || result != 0;
}
