# Injecting a "Userspace Reboot" Row into iOS Settings (`l8rebootui.dylib`) on iOS 15–18

> Research note scoped for **Liter8** on **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 `T8020`, PPL without TXM/SPTM) running iOS 18.7.12 (`22H390`)**, covering iOS 15–18 compatibility for a `Preferences`-only `TweakInject` dylib (`l8rebootui.dylib`, `Executables: [Preferences]`) implemented strictly with `class_getInstanceMethod` + `method_setImplementation` (matching [`device/localauthfix/l8localauth.m`](../../device/localauthfix/l8localauth.m) — no inline code patching, no `__DATA,__interpose`, no linkage to private frameworks such as `Preferences.framework`, and no linkage beyond `Foundation` / `libSystem` / `libobjc`).
>
> Backed by primary GitHub repositories pinned to exact commit hashes, Apple iPhoneOS SDK headers, and local Liter8 repository files. Every closed-source Apple runtime behavior not directly observed in inspected sources — and every on-device behavior of `l8rebootui.dylib` on `22H390` — is explicitly marked **`UNVERIFIED`**.

---

## 1. Executive Summary & Design Ruling Input

The operator design notes describe both:
- `Settings > General > [new row "Userspace Reboot"] > confirm alert`, and
- *"appends one specifier row to the Settings root list (General)"*.

Primary-source evidence across iOS 15–18 resolves this ambiguity cleanly:

1. **On iOS 18 (including the `18.7.x` / `22H390` line), the Settings root list is SwiftUI (`SettingsApp` / `PrimarySettingsListDataModelProvider`), NOT `PSUIPrefsListController`.** Both `PSUIPrefsListController` and `PSUIPrefsRootController` were removed from `PreferencesUI.framework` in iOS 18.0 (`22A5282m`). There is no `PSListController` `-specifiers` model on the iOS 18 root list to append a `PSSpecifier` to.
2. **Settings > General (`PSGGeneralController` in `/System/Library/PrivateFrameworks/Settings/GeneralSettingsUI.framework/GeneralSettingsUI`) remains a UIKit `PSListController` subclass on iOS 15, 16, 17, AND 18** (`18.5` `22F76` and `18.7.6`–`18.7.7` `22H320`–`22H340` verified in `blacktop/ipsw-diffs`, with `-[PSGGeneralController specifiers]` present).
3. **Recommendation for the design doc:** Target **`PSGGeneralController`** (`Settings > General`) across all of iOS 15–18 (with lazy-load watching via `objc_addLoadImageFunc` + `-fno-objc-arc`). This puts `"Userspace Reboot"` deterministically at **`Settings > General > Userspace Reboot`** on iOS 15–18, works on target `22H390`, and keeps the implementation small and uniform. *(If root-list placement on iOS 15–17 were ever desired separately, `PSUIPrefsListController` could be targeted only on `< iOS 18`, but `22H390` cannot place a `PSSpecifier` row in the root list.)*

---

## 2. Target Classes Across iOS 15–18 (`PreferencesUI` vs `GeneralSettingsUI` vs `Preferences`)

### 2.1 Primary-Source Version Matrix

| iOS Version | Settings Root List (`Preferences.app`) | Settings > General (`General`) | Primary-Source Evidence |
| --- | --- | --- | --- |
| **iOS 12** (historical baseline) | `PSUIPrefsListController` (`PreferencesUI.framework`) inside `PSUIPrefsRootController` (`PSRootController`) | `PSUIGeneralController` (`PreferencesUI.framework`, `: PSListController`) | `nst/iOS-Runtime-Headers`: [`PSUIPrefsListController.h`](https://github.com/nst/iOS-Runtime-Headers/blob/fbb634c78269b0169efdead80955ba64eaaa2f21/PrivateFrameworks/PreferencesUI.framework/PSUIPrefsListController.h), [`PSUIGeneralController.h`](https://github.com/nst/iOS-Runtime-Headers/blob/fbb634c78269b0169efdead80955ba64eaaa2f21/PrivateFrameworks/PreferencesUI.framework/PSUIGeneralController.h); `KeepMyJB`: [`Tweak.xm#L51-L63`](https://github.com/iCrazeiOS/KeepMyJB/blob/d170d8f16047ea7dfd5f465aca88d3428c9bb0bc/Tweak.xm#L51-L63) |
| **iOS 13–14** | `PSUIPrefsListController` (`PreferencesUI.framework`) | `PSGGeneralController` (`GeneralSettingsUI.framework`, `: PSListController`) | `KeepMyJB`: [`Tweak.xm#L5-L29`](https://github.com/iCrazeiOS/KeepMyJB/blob/d170d8f16047ea7dfd5f465aca88d3428c9bb0bc/Tweak.xm#L5-L29) (`%group iOS13` hooks `PSGGeneralController`) |
| **iOS 15–17** (`17.0.3` / `17.5.1` verified) | `PSUIPrefsListController` (`PreferencesUI.framework`, `: PSListController`) inside `PSUIPrefsRootController` | `PSGGeneralController` (`GeneralSettingsUI.framework`, `: PSListController`) | `qingralf/iOS16-Runtime-Headers`: [`PSUIPrefsListController.h`](https://github.com/qingralf/iOS16-Runtime-Headers/blob/419e481cabff3393288aaa436f2d98e27bc2ed57/PrivateFrameworks/PreferencesUI.framework/PSUIPrefsListController.h); `MTACS/iOS-17-Runtime-Headers`: [`PSUIPrefsListController.h`](https://github.com/MTACS/iOS-17-Runtime-Headers/blob/d1d960dfaa4107765dd7fcf891e4967c0930d5fd/PrivateFrameworks/PreferencesUI.framework/PSUIPrefsListController.h), [`PSUIPrefsRootController.h`](https://github.com/MTACS/iOS-17-Runtime-Headers/blob/d1d960dfaa4107765dd7fcf891e4967c0930d5fd/PrivateFrameworks/PreferencesUI.framework/PSUIPrefsRootController.h) |
| **iOS 18** (`18.0`–`18.7.7` verified; `22H390` target) | **SwiftUI `SettingsApp`** (`_TtGC7SwiftUI32NavigationStackHostingControllerVS_7AnyView_`, `PrimarySettingsListDataModelProvider`, `Settings.framework`); **`PSUIPrefsListController` / `PSUIPrefsRootController` removed** | **`PSGGeneralController`** (`/System/Library/PrivateFrameworks/Settings/GeneralSettingsUI.framework/GeneralSettingsUI`, `: PSListController`, `-[PSGGeneralController specifiers]` present) | `qingralf/iOS18-Runtime-Headers`: [`PreferencesUI.framework`](https://github.com/qingralf/iOS18-Runtime-Headers/tree/cfdd406d3a0bbac8473571dda5482e155b1cc402/PrivateFrameworks/PreferencesUI.framework) (23 files, no `PSUIPrefsListController`), [`Settings.framework`](https://github.com/qingralf/iOS18-Runtime-Headers/tree/cfdd406d3a0bbac8473571dda5482e155b1cc402/PrivateFrameworks/Settings.framework); `blacktop/ipsw-diffs`: [`17_5_1_21F90__vs_18_0_22A5282m/DYLIBS/PreferencesUI.md`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/17_5_1_21F90__vs_18_0_22A5282m/DYLIBS/PreferencesUI.md), [`18_5_22F76__vs_26_0_23A5260n/MACHOS/Preferences.md`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/18_5_22F76__vs_26_0_23A5260n/MACHOS/Preferences.md), [`18_5_22F76__vs_26_0_23A5260n/DYLIBS/GeneralSettingsUI.md`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/18_5_22F76__vs_26_0_23A5260n/DYLIBS/GeneralSettingsUI.md), [`18_7_6_22H320__vs_18_7_7_22H340/DYLIBS/GeneralSettingsUI.md`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/18_7_6_22H320__vs_18_7_7_22H340/DYLIBS/GeneralSettingsUI.md); `NightwindDev/PowerSettings`: [`Sources/Tweak.swift#L10-L16`](https://github.com/NightwindDev/PowerSettings/blob/7e53cbf086c0babf5fbd1875314787afda986022/Sources/Tweak.swift#L10-L16); `dhinakg/preferenceloader`: [`Tweak.xm#L137-L145`](https://github.com/dhinakg/preferenceloader/blob/c788b66e8f1acdac3b48d0eb12929d7dbf1ad421/Tweak.xm#L137-L145) |

### 2.2 Detailed Architectural Differences on iOS 15–18

1. **`Preferences.framework` (`/System/Library/PrivateFrameworks/Preferences.framework/Preferences`):**
   - Still exists and houses the core UIKit table machinery across iOS 15–18: `PSListController`, `PSViewController`, `PSRootController`, `PSSpecifier`, `PSConfirmationSpecifier`, and `PSTableCell` (verified in [`qingralf/iOS18-Runtime-Headers` `PSListController.h`](https://github.com/qingralf/iOS18-Runtime-Headers/blob/cfdd406d3a0bbac8473571dda5482e155b1cc402/PrivateFrameworks/Preferences.framework/PSListController.h) and [`PSSpecifier.h`](https://github.com/qingralf/iOS18-Runtime-Headers/blob/cfdd406d3a0bbac8473571dda5482e155b1cc402/PrivateFrameworks/Preferences.framework/PSSpecifier.h)).
   - Note that in iOS 16–18 `PSListController.h` (`L55`), the `_specifiers` ivar is typed `NSArray * _specifiers;` (not `NSMutableArray *`).
2. **`PreferencesUI.framework` (`/System/Library/PrivateFrameworks/PreferencesUI.framework/PreferencesUI`):**
   - On iOS 15–17, it exported `PSUIPrefsListController` (the Settings root table) and `PSUIPrefsRootController`.
   - In iOS 18.0 (`22A5282m`), `PreferencesUI.framework` shrank from `1550` functions / `2102` symbols to `939` functions / `1304` symbols (`ipsw-diffs` [`17_5_1_21F90__vs_18_0_22A5282m/DYLIBS/PreferencesUI.md`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/17_5_1_21F90__vs_18_0_22A5282m/DYLIBS/PreferencesUI.md)). In [`qingralf/iOS18-Runtime-Headers`](https://github.com/qingralf/iOS18-Runtime-Headers/tree/cfdd406d3a0bbac8473571dda5482e155b1cc402/PrivateFrameworks/PreferencesUI.framework), only 23 classes remain (Face ID / Touch ID / Passcode / Device TakeOver), and `PSUIPrefsListController` / `PSUIPrefsRootController` are absent.
3. **`/Applications/Preferences.app/Preferences` (Settings root list on iOS 18):**
   - `NightwindDev/PowerSettings` ([`Sources/Tweak.swift#L10-L16`](https://github.com/NightwindDev/PowerSettings/blob/7e53cbf086c0babf5fbd1875314787afda986022/Sources/Tweak.swift#L10-L16)) switches on `@available(iOS 18, *)` from `PSUIPrefsListController` to SwiftUI's `_TtGC7SwiftUI32NavigationStackHostingControllerVS_7AnyView_`, abandoning specifier injection entirely on iOS 18 in favor of adding a `UIBarButtonItem` (`initTopMenu`) in `viewDidLoad` that presents a SwiftUI `UIHostingController`.
   - `blacktop/ipsw-diffs` [`18_5_22F76__vs_26_0_23A5260n/MACHOS/Preferences.md`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/18_5_22F76__vs_26_0_23A5260n/MACHOS/Preferences.md) shows the exact symbols present inside iOS 18.5 (`22F76`) `Preferences.app` (lines marked `-` prior to iOS 26): `SettingsApp`, `PrimarySettingsListDataModelProvider`, `GeneralSettingsListItemProvider`, `_TtC11SettingsApp38PrimaryAppleAccountListSectionProvider`, `route(_:primarySettingsListDataModel:)`. The iOS 18 Settings root list is therefore SwiftUI-backed with no `PSListController` `-specifiers` hook point.
4. **`GeneralSettingsUI.framework` (`/System/Library/PrivateFrameworks/Settings/GeneralSettingsUI.framework/GeneralSettingsUI`):**
   - Directly linked by `/Applications/Preferences.app/Preferences` in both 17.5.1 and 18.0 (`ipsw-diffs` [`17_5_1_21F90__vs_18_0_22A5282m/MACHOS/Preferences.md`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/17_5_1_21F90__vs_18_0_22A5282m/MACHOS/Preferences.md)), and present in `18.5` (`22F76`) and `18.7.6`–`18.7.7` (`22H320`–`22H340`).
   - `ipsw-diffs` [`18_5_22F76__vs_26_0_23A5260n/DYLIBS/GeneralSettingsUI.md`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/18_5_22F76__vs_26_0_23A5260n/DYLIBS/GeneralSettingsUI.md) proves `PSGGeneralController` retains `-[PSGGeneralController specifiers]`, `-[PSGGeneralController reloadAsyncSpecifiersWithCompletion:]`, and `-[PSGGeneralController tableView:cellForRowAtIndexPath:]` throughout iOS 18 (it is only in iOS 26 that Apple begins refactoring parts of `GeneralSettingsUI`, e.g., removing `tableView:cellForRowAtIndexPath:` on `PSGGeneralController`).
   - `dhinakg/preferenceloader` ([`Tweak.xm#L137-L145`](https://github.com/dhinakg/preferenceloader/blob/c788b66e8f1acdac3b48d0eb12929d7dbf1ad421/Tweak.xm#L137-L145), commit `c788b66e8f1a` *"Cursed iOS 18 support"*) uses `PSGGeneralController` as its iOS 18 target when `PSUIPrefsListController` and legacy `PrefsListController` are both `Nil`.
   - **Important `UNVERIFIED` caveat for `PSGGeneralController`:** Both `qingralf/iOS18-Runtime-Headers` and `qingralf/iOS16-Runtime-Headers` recorded `0 classes` for `GeneralSettingsUI.framework` (because RuntimeBrowser had not loaded that framework when dumping), and `MTACS/iOS-17-Runtime-Headers` returned 404 for it. Thus, while `PSGGeneralController : PSListController` and `-[PSGGeneralController specifiers]` are verified by `KeepMyJB` + `dhinakg/preferenceloader` + `ipsw-diffs`, **`PSGGeneralController`'s full iOS 18.7.12 (`22H390`) method list, ivars, and exact specifier IDs (e.g. `SHUTDOWN_LABEL` vs `ABOUT_SPECIFIER`) are `UNVERIFIED`** until inspected on `22H390` or extracted `GeneralSettingsUI`.

---

## 3. `PSSpecifier` Creation Without Linking `Preferences.framework`

### 3.1 Runtime Lookup & `PSCellType` Constants

Per Liter8's existing pattern in [`device/localauthfix/l8localauth.m`](../../device/localauthfix/l8localauth.m) and [`device/cdpfix/l8cdp.m`](../../device/cdpfix/l8cdp.m), do **not** link `Preferences.framework` (and verify its absence via `otool -arch "$arch" -L` in `build.sh`). Look up `PSSpecifier` dynamically:

```objc
Class specCls = objc_lookUpClass("PSSpecifier");
if (specCls == Nil) return nil;
```
*(Or `NSClassFromString(@"PSSpecifier")` — note [`l8localauth.m`](../../device/localauthfix/l8localauth.m) uses `objc_lookUpClass` for all swizzled classes and `NSClassFromString` when needed.)*

Verified `PSCellType` integer values from [`theos/headers/Preferences/PSTableCell.h#L5-L22`](https://github.com/theos/headers/blob/f714f5cdd37dd11af2597d3b60c7e9fa1d09faf0/Preferences/PSTableCell.h#L5-L22):

| Enum Constant | Value (`NSInteger` / `long`) | Role |
| --- | --- | --- |
| `PSGroupCell` | `0` | Section header/footer group divider |
| `PSLinkCell` | `1` | Push navigation row |
| `PSButtonCell` | `13` | Tappable action button row |

### 3.2 Constructing the Group & Button Specifiers

Verified selectors on `PSSpecifier` in iOS 17 ([`MTACS/iOS-17-Runtime-Headers` `PSSpecifier.h`](https://github.com/MTACS/iOS-17-Runtime-Headers/blob/d1d960dfaa4107765dd7fcf891e4967c0930d5fd/PrivateFrameworks/Preferences.framework/PSSpecifier.h)) and iOS 18 ([`qingralf/iOS18-Runtime-Headers` `PSSpecifier.h#L71-L142`](https://github.com/qingralf/iOS18-Runtime-Headers/blob/cfdd406d3a0bbac8473571dda5482e155b1cc402/PrivateFrameworks/Preferences.framework/PSSpecifier.h#L71-L142)):

- `+ (id)groupSpecifierWithID:(id)arg1;` (`+emptyGroupSpecifier` / `+groupSpecifierWithID:name:`)
- `+ (id)preferenceSpecifierNamed:(id)arg1 target:(id)arg2 set:(SEL)arg3 get:(SEL)arg4 detail:(Class)arg5 cell:(long long)arg6 edit:(Class)arg7;`
  - Compiler-verified `arm64e` iPhoneOS SDK method encoding: **`@72@0:8@16@24:32:40#48q56#64`** (stripped: **`@@:@@::#q#`**, 9 arguments including `self` and `_cmd`).
- `+ (id)deleteButtonSpecifierWithName:(id)arg1 target:(id)arg2 action:(SEL)arg3;` (used by [`rpetrich/CacheClearer/Tweak.x#L13`](https://github.com/rpetrich/CacheClearer/blob/216dd186aface6243ca94810bf9fbadc5f8c3066/Tweak.x#L13), renders red destructive text via `PSDeleteButtonCell`; whereas `preferenceSpecifierNamed:...:cell:13` used by [`opa334/CCSupport/Tweak.xm#L1069-L1078`](https://github.com/opa334/CCSupport/blob/60acdd5b60995c401d3127af716eaeb4831c92d2/Tweak.xm#L1069-L1078) renders a standard `PSButtonCell` row).
- **`specifierWithProperties:` note:** Neither iOS 17/18 `PSSpecifier.h` nor `theos/headers/Preferences/PSSpecifier.h` declares a `+specifierWithProperties:` class method. `PSSpecifier` provides `+specifierWithSpecifier:`, `-setProperties:(NSDictionary *)`, and `-setProperty:(id)value forKey:(NSString *)key`.
- Essential instance setters on `PSSpecifier` (all standard `objc_msgSend` signatures):
  - `- (void)setIdentifier:(NSString *)identifier;` (`"v@:@"`) — e.g., `@"L8_USERSPACE_REBOOT"` (and group `@"L8_USERSPACE_REBOOT_GROUP"`).
  - `- (void)setProperty:(id)val forKey:(NSString *)key;` (`"v@:@@"`):
    - `@YES` for `@"enabled"` (`PSEnabledKey` in [`theos/headers/Preferences/PSSpecifier.h#L49`](https://github.com/theos/headers/blob/f714f5cdd37dd11af2597d3b60c7e9fa1d09faf0/Preferences/PSSpecifier.h#L49); matches [`CCSupport/Tweak.xm#L1077`](https://github.com/opa334/CCSupport/blob/60acdd5b60995c401d3127af716eaeb4831c92d2/Tweak.xm#L1077)).
    - Optional `@"footerText"` (`PSFooterTextGroupKey`) on the group specifier if a subtitle explanation is desired.
  - `- (void)setButtonAction:(SEL)sel;` (`"v@::"`) / `- (SEL)buttonAction;` (`":@:"`).

### 3.3 Icon Handling (`setupIconImage*`), `PSCategoryCell`, and `PSTableCell` Linkage

1. **`setupIconImage` vs verified selectors:** No bare `-setupIconImage` selector exists in inspected `PSSpecifier.h`, `PSTableCell.h`, or `PSListController.h` across `nst` (iOS 12-era), `iOS16`, `iOS17`, `iOS18`, or `theos/headers`. The real methods on `PSSpecifier` (`iOS 17` `L138-139`, `iOS 18` `L141-142`) are:
   - `- (void)setupIconImageWithBundle:(id)arg1;` (`"v@:@"`)
   - `- (void)setupIconImageWithPath:(id)arg1;` (`"v@:@"`)
   And `PSTableCell` (`iOS 17/18` [`PSTableCell.h`](https://github.com/qingralf/iOS18-Runtime-Headers/blob/cfdd406d3a0bbac8473571dda5482e155b1cc402/PrivateFrameworks/Preferences.framework/PSTableCell.h)) loads icons internally during `refreshCellContentsWithSpecifier:` via `getIcon`, `getIconFromIconServices`, `getLazyIcon`, and `loadISIconFromSpecifier:`, reading `PSIconImageKey` (`@"iconImage"`), `PSBundleIconPathKey` (`@"icon"`), etc.
2. **`PSCategoryCell`:** `PSCategoryCell` was **not found** in `Preferences.framework`, `PreferencesUI.framework`, `Settings.framework`, `theos/headers`, or `blacktop/ipsw-diffs` across iOS 12–18 (`UNVERIFIED` whether it ever existed in pre-iOS 12 private headers). Standard rows in `PSListController` / `PSGGeneralController` use `PSTableCell` subclasses from `Preferences.framework` (`PSButtonCell` = `13` or `PSDeleteButtonCell`), instantiated by `Preferences.framework` itself without any `PSTableCell` symbol linkage from `l8rebootui.dylib`.
3. **Practical guidance for `"Userspace Reboot"`:** In **Settings > General**, action rows such as *Shut Down* / *Transfer or Reset iPhone* do not carry left-side app icons; omitting an icon (`cell:13`, text-only `PSButtonCell`) avoids bundle/icon resource lookup entirely. If an icon is ever desired without disk assets, `[UIImage systemImageNamed:@"arrow.clockwise"]` (via `objc_lookUpClass("UIImage")`) can be stored via `[spec setProperty:img forKey:@"iconImage"]` (rendered by `PSTableCell` inside `Preferences.framework` — exact visual layout with `PSButtonCell` `13` vs `PSLinkCell` `1` on `22H390` is `UNVERIFIED`).

---

## 4. Tap Delivery Mechanics & Choosing Hook Selectors

### 4.1 What Exists vs Does Not Exist in `Preferences.framework`

From [`qingralf/iOS18-Runtime-Headers` `PSListController.h`](https://github.com/qingralf/iOS18-Runtime-Headers/blob/cfdd406d3a0bbac8473571dda5482e155b1cc402/PrivateFrameworks/Preferences.framework/PSListController.h) and [`PSSpecifier.h`](https://github.com/qingralf/iOS18-Runtime-Headers/blob/cfdd406d3a0bbac8473571dda5482e155b1cc402/PrivateFrameworks/Preferences.framework/PSSpecifier.h):

- **Verified selectors on `PSListController`:**
  - `- (id)specifiers;` (`"@@:"`)
  - `- (void)setSpecifiers:(id)arg1;` (`"v@:@"`)
  - `- (void)addSpecifiersFromArray:(id)arg1 animated:(bool)arg2;` (`"v@:@B"`)
  - `- (void)insertContiguousSpecifiers:(id)arg1 afterSpecifierID:(id)arg2 animated:(bool)arg3;` (`"v@:@@B"`)
  - `- (id)specifierForID:(id)arg1;` (`"@@:@"`)
  - `- (id)specifierAtIndexPath:(id)arg1;` (`"@@:@"`)
  - `- (void)tableView:(id)arg1 didSelectRowAtIndexPath:(id)arg2;` (`"v@:@@"`)
  - `- (bool)performButtonActionForSpecifier:(id)arg1;` (`"B@:@"`)
  - `- (bool)performActionForSpecifier:(id)arg1;` (`"B@:@"`)
  - `- (bool)performLoadActionForSpecifier:(id)arg1;` (`"B@:@"`)
  - `- (void)showConfirmationViewForSpecifier:(id)arg1;` (`"v@:@"`)
- **Verified selectors on `PSSpecifier`:**
  - `- (void)setButtonAction:(SEL)arg1;` / `- (SEL)buttonAction;`
  - `- (void)setControllerLoadAction:(SEL)arg1;` / `- (SEL)controllerLoadAction;` (used for lazy loading / controller presentation hooks, **not** button taps)
  - `- (void)performButtonAction;` / `- (void)performLegacyAction;` / `- (void)performConfirmationAction;`
- **Clarification of selectors named in the brief:**
  - **`-_handleSpecifier:`** does **not** exist in inspected `PSListController.h` (`nst`, `iOS16`, `iOS17`, `iOS18`, `theos/headers`).
  - **`-setSpecifier:`** exists on `PSViewController` / `PSListController` as the setter for the controller's *own* parent `PSSpecifier *` when pushed onto a navigation stack — it is **not** a tap-delivery callback.

### 4.2 Tap Delivery Flow & Constraint: `method_setImplementation` Only

In UIKit `PSListController`, tapping a `PSButtonCell` (`13`) row goes through `tableView:didSelectRowAtIndexPath:` (`UITableViewDelegate`), which resolves the tapped row's `PSSpecifier *` (`specifierAtIndexPath:`) and for button cells invokes `performButtonActionForSpecifier:` -> `[specifier performButtonAction]` -> `[specifier.target performSelector:specifier.buttonAction withObject:specifier]` (exact internal branching inside closed-source `Preferences.framework` and whether `PSGGeneralController` overrides `tableView:didSelectRowAtIndexPath:` on `22H390` are **`UNVERIFIED`**; note legacy `PSUIGeneralController.h` did override `tableView:didSelectRowAtIndexPath:`, whereas `18_5_22F76__vs_26_0_23A5260n/DYLIBS/GeneralSettingsUI.md` shows `-[PSGGeneralController tableView:cellForRowAtIndexPath:]` and `-[PSGGeneralController specifiers]` without mentioning `didSelectRowAtIndexPath:`).

Because `l8rebootui.dylib` restricts itself to **`class_getInstanceMethod` + `method_setImplementation`** (avoiding even `class_addMethod` on Apple's `PSGGeneralController`, avoiding `MSHookMessageEx`/`libellekit` linkage, and avoiding `-Wl,-undefined,dynamic_lookup`), there are **two clean ways** to deliver taps without adding methods to Apple's class:

1. **Recommended — Hook `tableView:didSelectRowAtIndexPath:` (`"v@:@@"`) + `performButtonActionForSpecifier:` (`{"B@:@", "c@:@"}`) (or hook `didSelectRowAtIndexPath:` alone) and match identifier `@"L8_USERSPACE_REBOOT"`:**
   - Give the created `PSSpecifier` `identifier = @"L8_USERSPACE_REBOOT"`, `cell = 13` (`PSButtonCell`), `enabled = @YES`, `target = self` (or a dummy local object), and `buttonAction = @selector(l8_unused:)` (or `NULL`; note setting a non-NULL `target` + `buttonAction` ensures `PSTableCell` / `tableView:shouldHighlightRowAtIndexPath:` treats the cell as interactive).
   - **Important ObjC inheritance rule:** `class_getInstanceMethod(PSGGeneralController, sel)` returns a `Method` owned by superclass `PSListController` if `PSGGeneralController` does not override `sel`. Swapping it with `method_setImplementation` therefore intercepts all `PSListController` instances in `Preferences` — which is safe **provided** the replacement checks `[self isKindOfClass:gGeneralClass]` AND `[specifier.identifier isEqualToString:@"L8_USERSPACE_REBOOT"]` (and immediately forwards everything else to `orig(...)`).
   - In `l8_didSelectRowAtIndexPath(id self, SEL _cmd, id tableView, id indexPath)`:
     - Only when `[self isKindOfClass:gGeneralClass]` and `indexPath != nil`: call `[self specifierAtIndexPath:indexPath]` via `objc_msgSend`; if its `identifier` is `@"L8_USERSPACE_REBOOT"`, deselect the row (`[tableView deselectRowAtIndexPath:indexPath animated:YES]`), present the `UIAlertController` on `self`, and return without calling `orig` (so `buttonAction` is never sent to a non-existent selector).
     - Also hooking `performButtonActionForSpecifier:` (matching `[self isKindOfClass:gGeneralClass]` and `spec.identifier == @"L8_USERSPACE_REBOOT"`, checking `self.presentedViewController == nil` before presenting, and returning `YES` without calling `orig`) covers VoiceOver / keyboard / accessibility activation paths that bypass `didSelectRowAtIndexPath:`.
2. **Alternative — Local helper target object (`L8RebootRowTarget`) compiled inside `l8rebootui.m`:**
   - Define `@interface L8RebootRowTarget : NSObject` in `l8rebootui.m` with `- (void)handleRebootTap:(id)specifier;` (1 arg) and set `specifier.target = sharedTarget`, `specifier.buttonAction = @selector(handleRebootTap:)`, plus `specifier.weakUserInfo = self` (via `-[PSSpecifier setWeakUserInfo:]`, verified in iOS 17/18 `PSSpecifier.h`, avoiding strong reference cycles).
   - **Caveat (`UNVERIFIED`):** Relies on `Preferences.framework` passing `specifier` as the argument to `buttonAction` (`handleRebootTap:`). While standard `PSSpecifier` button actions (e.g. `-[PSUIGeneralController shutDown:]`, `-[PSSystemPolicyForApp _handleAddAccountButtonAction:]`, `-[PSSpecifier _music_specifierButtonAction:]`) take 1 `(id)specifier` argument, [`CCSupport/Tweak.xm#L872,L1078`](https://github.com/opa334/CCSupport/blob/60acdd5b60995c401d3127af716eaeb4831c92d2/Tweak.xm#L872) defines a 0-argument `buttonAction` (`@selector(ccs_resetButtonPressed)`). On `arm64e`, an extra argument in `x2` is harmless to a 0-arg callee, whereas reading `x2` in a 1-arg callee if a caller ever passed 0 args would read garbage! Hooking `tableView:didSelectRowAtIndexPath:` / `performButtonActionForSpecifier:` directly receives `(self, _cmd, ...)` deterministically with zero ABI ambiguity.

---

## 5. Safest Selectors, Exact ObjC Type Encodings, and Idempotency on Reloads

### 5.1 Compiler-Verified ObjC Type Encodings (`arm64e` iPhoneOS SDK)

Verified by compiling the exact signatures with `xcrun clang -isysroot <iPhoneOS.sdk> -arch arm64e -miphoneos-version-min=15.0 -S`, stripped of stack/frame digits via [`l8_encoding_letters`](../../device/localauthfix/l8_hooking.h#L102-L116):

| Class / Target | Selector | Raw `arm64e` Encoding | Stripped (`l8_encoding_letters`) | Args | Swizzle Guard |
| --- | --- | --- | --- | --- | --- |
| `PSGGeneralController` | `specifiers` | `@16@0:8` | `"@@:"` | `2` | `l8_swap_exact` |
| `PSGGeneralController` (or `PSListController`) | `viewWillAppear:` | `v20@0:8B16` | `"v@:B"` (accept `"v@:c"`) | `3` | `l8_swap_any` |
| `PSGGeneralController` (or `PSListController`) | `tableView:didSelectRowAtIndexPath:` | `v32@0:8@16@24` | `"v@:@@"` | `4` | `l8_swap_exact` |
| `PSListController` | `performButtonActionForSpecifier:` | `B24@0:8@16` | `"B@:@"` (accept `"c@:@"`) | `3` | `l8_swap_any` |
| `PSSpecifier` (called via `objc_msgSend`) | `preferenceSpecifierNamed:target:set:get:detail:cell:edit:` | `@72@0:8@16@24:32:40#48q56#64` | `"@@:@@::#q#"` | `9` | — |
| `UIViewController` (called via `objc_msgSend`) | `presentViewController:animated:completion:` | `v36@0:8@16B24@?28` | `"v@:@B@?"` | `5` | — |
| `UIAlertController` (called via `objc_msgSend`) | `alertControllerWithTitle:message:preferredStyle:` | `@40@0:8@16@24q32` | `"@@:@@q"` | `5` | — |
| `UIAlertAction` (called via `objc_msgSend`) | `actionWithTitle:style:handler:` | `@40@0:8@16q24@?32` | `"@@:@q@?"` | `5` | — |

### 5.2 Injecting the Row: `-specifiers` vs `-viewWillAppear:` and Idempotency

Both entry points exist across iOS 15–18 and merit comparison:

1. **Option 1 — Hook `-[PSGGeneralController specifiers]` (`"@@:"`):**
   - `ipsw-diffs` confirms `-[PSGGeneralController specifiers]` is defined directly on `PSGGeneralController` in `GeneralSettingsUI` (so `method_setImplementation` touches only `PSGGeneralController`, not all `PSListController` subclasses).
   - **Critical iOS 18 immutability pitfall (`dhinakg/preferenceloader` [`Tweak.xm#L104-L119`](https://github.com/dhinakg/preferenceloader/blob/c788b66e8f1acdac3b48d0eb12929d7dbf1ad421/Tweak.xm#L104-L119)):** On iOS 18, `_specifiers` returned by `PSGGeneralController`'s `-specifiers` can be an **immutable `NSArray`**. Attempting `[(NSMutableArray *)orig addObject:...]` crashes with `NSInvalidArgumentException` (`unrecognized selector`).
   - **Idempotency across repeated calls & reloads:** `PSListController` calls `-specifiers` repeatedly (first load, `reloadSpecifiers`, `reloadAsyncSpecifiersWithCompletion:` for VPN/Profiles/Fonts, and queries). Do **not** rely solely on a static `BOOL` or `first = (_specifiers == nil)` flag before calling `orig`, because `reloadSpecifiers` / `reloadAsyncSpecifiersWithCompletion:` can rebuild `_specifiers` later. Instead:
     1. Call `NSArray *orig = origSpecifiers(self, _cmd);` and return immediately if `orig == nil`, `!l8_is_preferences_process()`, or a runtime kill-switch marker is inactive (or re-entrancy guard is active).
     2. Scan `orig` for an existing specifier with `[[s identifier] isEqualToString:@"L8_USERSPACE_REBOOT"]` — if already present, return `orig` untouched.
     3. Otherwise, construct `groupSpec` (`PSGroupCell = 0`, ID `@"L8_USERSPACE_REBOOT_GROUP"`) + `buttonSpec` (`PSButtonCell = 13`, ID `@"L8_USERSPACE_REBOOT"`), create `NSMutableArray *updated = [orig mutableCopy]`, append both (or insert relative to a found anchor), and synchronize `PSListController`'s cached state (`setSpecifiers:updated` or `object_setIvar` + `prepareSpecifiersMetadata`, guarded against re-entering `-specifiers`).
     4. **Important `UNVERIFIED` note:** Whether calling `[self setSpecifiers:updated]` inside `-[PSGGeneralController specifiers]` re-enters `-specifiers` or triggers redundant `UITableView reloadData`, and whether `dhinakg`'s `object_setIvar` (`MSHookIvar`) without `prepareSpecifiersMetadata` always rebuilds `_groups` / `_specifiersByID` on `22H390` `PSGGeneralController`, are **`UNVERIFIED`** without live `22H390` testing or `Preferences.framework` disassembly.
2. **Option 2 — Hook `viewWillAppear:` (`"v@:B"` / `"v@:c"`) + `[self addSpecifiersFromArray:@[groupSpec, buttonSpec] animated:NO]` (cf. [`KeepMyJB/Tweak.xm#L22-L26`](https://github.com/iCrazeiOS/KeepMyJB/blob/d170d8f16047ea7dfd5f465aca88d3428c9bb0bc/Tweak.xm#L22-L26)):**
   - Uses `PSListController`'s own mutator (`addSpecifiersFromArray:animated:` or `insertContiguousSpecifiers:afterSpecifierID:animated:`), which delegates `_specifiers` copy/mutability, `_groups` section indices, `_specifiersByID` map, and `UITableView` insertion directly to Apple's `Preferences.framework` with **zero direct ivar access**.
   - Guarded idempotently with `[self specifierForID:@"L8_USERSPACE_REBOOT"] == nil` (and `[self isKindOfClass:gGeneralClass]`) so repeated `viewWillAppear:` calls never duplicate the row, while post-reload re-appearances restore it if wiped.
   - Trade-offs: (a) if `PSGGeneralController` inherits `viewWillAppear:` from `PSListController`, `method_setImplementation` intercepts `PSListController`'s `Method`, so the `isKindOfClass:` guard is mandatory; (b) if `reloadAsyncSpecifiersWithCompletion:` reloads `_specifiers` *after* `viewWillAppear:` completes, the row might only appear on the next appear unless `specifiers` or `reloadSpecifiers` is hooked (`UNVERIFIED` on `22H390`).

### 5.3 Lazy-Loading Frameworks Safely (`-fno-objc-arc` + `objc_addLoadImageFunc`)

Matching [`device/localauthfix/l8localauth.m#L1529-L1579`](../../device/localauthfix/l8localauth.m#L1529-L1579) and [`device/cdpfix/l8cdp.m#L259-L293`](../../device/cdpfix/l8cdp.m#L259-L293):
- Compile `l8rebootui.m` with **`-fno-objc-arc`** so the `objc_addLoadImageFunc` callback performs only pure C Mach-O header parsing (`LC_ID_DYLIB` matching `"/GeneralSettingsUI.framework/"` and `"/Preferences.framework/"`) and never invokes `objc_retain`/`objc_release` while `libobjc` holds `map_images_nolock`.
- Dispatch `install_if_ready()` onto a serial queue (and guard each class's swizzles with `dispatch_once` + `gL8SwizzleLock` + idempotent `current == replacement` check).

---

## 6. Presenting the Confirm Alert Without Linking `UIKit` or `Preferences`

### 6.1 `UIAlertController` via `objc_lookUpClass` (`-framework Foundation` Only)

Every `TweakInject` ObjC dylib in this repository links **only `-framework Foundation`** (and implicitly `libSystem` / `libobjc`) and explicitly forbids linking target frameworks or `UIKit`:
- [`device/localauthfix/build.sh#L36-L38,L68,L88-L96`](../../device/localauthfix/build.sh#L36-L38)
- [`device/cdpfix/build.sh#L31,L49-L56`](../../device/cdpfix/build.sh#L31)
- [`device/realactfix/build.sh#L30,L47-L52`](../../device/realactfix/build.sh#L30)
- [`device/personafix/build.sh#L29,L38,L41-L42`](../../device/personafix/build.sh#L29)

Using `UIAlertController` (iOS 8+, avoiding deprecated `UIAlertView`) with zero `UIKit` linkage works identically to `l8localauth`'s `LACError` lookup ([`device/localauthfix/l8_hooking.h#L171-L182`](../../device/localauthfix/l8_hooking.h#L171-L182)):
- Because `Preferences.app` already links `/System/Library/Frameworks/UIKit.framework/UIKit` (`ipsw-diffs` [`MACHOS/Preferences.md`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/17_5_1_21F90__vs_18_0_22A5282m/MACHOS/Preferences.md)), `objc_lookUpClass("UIAlertController")` and `objc_lookUpClass("UIAlertAction")` are always resolved in-process.
- Constants verified in `iPhoneOS27.0.sdk` `UIKit.framework/Headers/UIAlertController.h`:
  - `UIAlertControllerStyleAlert = 1` (`L21`)
  - `UIAlertActionStyleDefault = 0`, `UIAlertActionStyleCancel = 1`, `UIAlertActionStyleDestructive = 2` (`L15-L17`)
- Present directly on the `PSGGeneralController` (`PSListController : PSViewController : UIViewController`) using `((void (*)(id, SEL, id, BOOL, id))objc_msgSend)(controller, sel_registerName("presentViewController:animated:completion:"), alert, YES, nil)`, checking `[controller presentedViewController] == nil` and `[controller respondsToSelector:presentSel]` first (matching [`CCSupport/Tweak.xm#L876-L908`](https://github.com/opa334/CCSupport/blob/60acdd5b60995c401d3127af716eaeb4831c92d2/Tweak.xm#L876-L908) and [`Choicy/ChoicyPrefs/CHPRootListController.m#L178-L194`](https://github.com/opa334/Choicy/blob/504e41b6ddfa24b52910c8fdc1b9875494dce55e/ChoicyPrefs/CHPRootListController.m#L178-L194)).
- **Host testability payoff:** Keeping linkage strictly at `-framework Foundation` allows `build.sh` to compile and run macOS host self-tests (mocking `PSGGeneralController`, `PSListController`, `PSSpecifier`, `UIAlertController`, `UIAlertAction`) without Xcode's iOS `UIKit` unavailable-on-macOS failure, preserving the same host-test convention as `l8localauth` and `l8cdp`.

### 6.2 Privilege Boundary Note (Out of Scope of UI Injection)

`Preferences.app` runs as `mobile` (`uid 501`, observed in [`device/localauthfix/l8_acm.m#L120-L122`](../../device/localauthfix/l8_acm.m#L120-L122)) and does **not** hold root or `com.apple.private.xpc.launchd.userspace-reboot`, whereas [`device/reboot/l8reboot.c#L70-L74`](../../device/reboot/l8reboot.c#L70-L74) and [`device/reboot/l8reboot.entitlements`](../../device/reboot/l8reboot.entitlements) require `geteuid() == 0` plus `com.apple.private.xpc.launchd.userspace-reboot` and `platform-application` for `reboot3(RB2_USERREBOOT)`. The confirm action inside `l8rebootui.dylib` therefore cannot execute `reboot3()` directly in-process and will need a separate privileged handoff design (not designed here).

---

## 7. `CODESIGNING / Invalid page` on `22H390` & Smallest On-Device Discriminating Test

### 7.1 Why `22H390` Has No Code-Signing Relaxation and Why This Design Avoids Faulting

1. **No `kernel-codesign-invalid` relaxation on `22H390`:**
   - [`Sources/Liter8Core/Profiles/FirmwareProfile.swift#L124-L164`](../../Sources/Liter8Core/Profiles/FirmwareProfile.swift#L124-L164) registers `ios18_7_12-22H390-d331` with `KernelPPLTrustCacheResolver` (`t8020-loaded-trust-cache-xnu11417-v1`), `KernelPPLRestrictedEntitlementsResolver` (`t8020-pmap-cs-devmode-xnu11417-v1`), and `kernel-credential-manager`, and registers **no** `kernel-codesign-invalid` variant.
   - [`Sources/Liter8Core/Resolvers/Kernel/KernelCodeSigningResolver.swift#L34-L42`](../../Sources/Liter8Core/Resolvers/Kernel/KernelCodeSigningResolver.swift#L34-L42) consequently emits `[]` — omitting `ppl-allow-invalid`, `vm-fault-cs-bypass`, and `vm-map-protect` ([`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L131-L145`](../runs/IPHONE11_6_22H390_RUNBOOK.md#L131-L145), [`docs/research/UNTETHERED_USERSPACE_REBOOT.md#L280`](UNTETHERED_USERSPACE_REBOOT.md#L280)). Any tweak that patches instructions in a signed executable page at runtime (e.g. `MSHookFunction` / `EKHook`) is expected to kill `Preferences` with `CODESIGNING / Invalid page`.
2. **How `l8rebootui.dylib` avoids it:**
   - **`class_getInstanceMethod` + `method_setImplementation`:** Rewrites only Objective-C method dispatch pointers (`IMP`) in writable Objective-C runtime metadata (`class_rw_t`/method list), never modifying any signed `__TEXT` code page — the exact mechanism already hardware-validated inside `arm64e` `Preferences` on `iPhone11,6` (`d331pap`, `22H390`) by `l8localauth.dylib` and `l8cdp.dylib` ([`README.md#L26-L31`](../../README.md#L26-L31), [`device/README.md#L219-L224,L267-L271`](../../device/README.md#L219-L224)).
   - **No `-Wl,-undefined,dynamic_lookup`, no `libellekit`/`CydiaSubstrate` linkage, no `__interpose`:** Avoids the fat `arm64+arm64e` `KERN_CODESIGN_ERROR` crash recorded in [`device/keychainprobe/l8keychain.m#L26-L32`](../../device/keychainprobe/l8keychain.m#L26-L32).
   - **Ad-hoc signing (`ldid -S -Icom.liter8.l8rebootui -Cadhoc`, `flags=0x2(adhoc)`):** Avoids `flags=0x0` signing refusal observed in `SpringBoard` ([`device/tweaksign/tweaksign.sh#L7-L10`](../../device/tweaksign/tweaksign.sh#L7-L10)).
   - **Zero entitlements (no `get-task-allow`):** AMFI kills ad-hoc binaries carrying `get-task-allow` ([`device/localauthfix/build.sh#L107-L113`](../../device/localauthfix/build.sh#L107-L113), [`device/personafix/build.sh#L44-L45`](../../device/personafix/build.sh#L44-L45)). Injected into `Preferences`, `l8rebootui.dylib` relies on `Preferences`'s own entitlements and `lhook`'s `/private/var/jb` sandbox grants (`com.apple.app-sandbox.read` + `com.apple.sandbox.executable`, [`device/launchdhook/lhook.c#L62-L66`](../../device/launchdhook/lhook.c#L62-L66)).

### 7.2 Smallest On-Device Discriminating Test (Operator-Only)

- **Precondition:** Normally booted, finalized `iPhone11,6` (`d331pap`, `22H390`) with `lhook` active (`/var/jb/.lhook_enabled`). Stage fat `arm64+arm64e` `l8rebootui.dylib` (ad-hoc `flags=0x2`, zero entitlements) and `l8rebootui.plist` (`Filter.Executables = ["Preferences"]`) into `/var/jb/usr/lib/TweakInject/` (root-owned, `0644`), then respawn Settings (`killall Preferences` over SSH — no DFU trip needed, per [`docs/USING_TWEAKS.md#L69-L70`](../USING_TWEAKS.md#L69-L70)).
- **Pass (proves hook loaded & UI safe):** Open **Settings > General**; verify `"Userspace Reboot"` row is visible at the bottom of General, `Preferences` stays alive (no crash report), `oslog` confirms `l8rebootui` installed in `Preferences` on `PSGGeneralController`, and tapping `"Userspace Reboot"` presents the confirm `UIAlertController` where *Cancel* dismisses cleanly.
- **Specific failures to watch for:**
  1. **`Preferences` dies at launch or when entering General with `CODESIGNING / Invalid page` (`SIGKILL` / `KERN_CODESIGN_ERROR`):** Either an unintended signed-page write/hook (`MSHookFunction`, `dynamic_lookup`) or missing `flags=0x2(adhoc)` / stray `get-task-allow` entitlement on `l8rebootui.dylib`.
  2. **`Preferences` stays alive, General opens, row is absent:** Check `oslog` for encoding rejection (`l8_encoding_letters` mismatch), `PSGGeneralController == Nil` (lazy framework image pattern missed), or `lhook_session=off`.
  3. **`Preferences` throws `NSInvalidArgumentException` (`__NSArrayI`) or `UITableView` `NSInternalInconsistencyException` when entering General:** Immutable `_specifiers` mutated in place or `_groups` / `_specifiersByID` out of sync with `_specifiers`.
- **Rollback:** `rm -f /var/jb/usr/lib/TweakInject/l8rebootui.dylib /var/jb/usr/lib/TweakInject/l8rebootui.plist && killall Preferences`.

---

## 8. Summary of `UNVERIFIED` Items

1. **Closed-source `PSGGeneralController` internals on iOS `18.7.12` (`22H390`):** Exact full method/ivar list, exact specifier IDs in General (e.g. `SHUTDOWN_LABEL`), whether `PSGGeneralController` overrides `tableView:didSelectRowAtIndexPath:` on `22H390`, and whether `[PSGGeneralController specifiers]` mutates `_specifiers`, returns an immutable `NSArray`, or calls `prepareSpecifiersMetadata` before returning (`GeneralSettingsUI.framework` had 0 dumped classes in `qingralf/iOS18-Runtime-Headers`).
2. **Closed-source `PSListController` sync semantics on `22H390`:** Exact interaction between `setSpecifiers:` vs `object_setIvar` + `prepareSpecifiersMetadata` inside `-specifiers`, vs `addSpecifiersFromArray:animated:` inside `-viewWillAppear:`, including post-appear timing of `-[PSGGeneralController reloadAsyncSpecifiersWithCompletion:]`.
3. **Closed-source `performButtonActionForSpecifier:` argument passing:** Whether `Preferences.framework` consistently passes `specifier` as the single parameter when invoking `specifier.buttonAction` across iOS 15–18 (avoided completely if tapping is intercepted in `tableView:didSelectRowAtIndexPath:` + `performButtonActionForSpecifier:`).
4. **`PSCategoryCell` and bare `setupIconImage`:** Not found in inspected iOS 12–18 headers (`nst`, `iOS16`, `iOS17`, `iOS18`, `theos/headers`); `UNVERIFIED` whether either existed in older pre-iOS 12 builds.
5. **All on-device `l8rebootui.dylib` behavior on `iPhone11,6` (`d331pap`, `22H390`):** Load survival under `TweakLoader.dylib` on `22H390`, row rendering in `PSGGeneralController`, tap handling, and `UIAlertController` presentation remain `UNVERIFIED` until the smallest on-device test in §7.2 is run.
