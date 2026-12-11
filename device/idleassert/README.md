# Temporary idle sleep protection

On iPhone 11 (n104ap, 24B156), a lock after disconnecting USB can leave
the screen black and both Wi-Fi and USB unresponsive. Keeping USB attached
avoids this transition. See [#50](https://github.com/Xplo8E/Liter8/issues/50)
and [gmartin08's test of a power assertion](https://github.com/Xplo8E/Liter8/issues/50#issuecomment-7439962020).

`idleassert` asks the power service to defer idle system sleep while the
command runs. The display can still turn off. Expect higher battery drain.
The hang inside sleep entry remains unresolved. This implementation still
needs testing on a phone.

From the repository root, build on a Mac with the iPhoneOS SDK.

```sh
mkdir -p .build
xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=15.0 -O2 -Wall -Wextra \
    -framework CoreFoundation -framework IOKit device/idleassert/idleassert.c -o .build/idleassert
```

Use a signed build on your test phone. With USB connected, start
`./idleassert` in a local terminal on the phone or over Wi-Fi. A terminal
connected through USB can close when unplugged, releasing the assertion.
Wait for the active message. If acquisition fails, keep USB connected.

For a device check, disconnect USB, lock the screen, wait a minute and
check both Wi-Fi reachability and wake with the side button. Repeat across
several locks. Reconnect USB before pressing Ctrl-C or closing the session.
The helper installs no boot job and makes no permanent settings changes.

`python3 Tests/idleassert-tests.py` checks acquisition, failure and signal
cleanup with a mock power service. It cannot verify sleep on hardware.
