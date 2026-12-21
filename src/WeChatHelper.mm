#import <Cocoa/Cocoa.h>
#import <UserNotifications/UserNotifications.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <stdint.h>
#import <string.h>
#import <stdatomic.h>
#import <unistd.h>

static NSString *const kAntiRecallEnabledKey = @"WeChatHelper_SilentAntiRecallEnabled";
static NSString *const kNotifSenderPidKey = @"wch_sender_pid";
static NSString *const kNotifRelayName = @"com.wechathelper.notif.relay";

static CFAbsoluteTime gLastBecameActiveTime = 0;
static CFAbsoluteTime gLastReopenTime = 0;
static BOOL gHadVisibleWindowBeforeReopen = YES;
static CFAbsoluteTime gSuppressReopenUntil = 0;
static BOOL gAllowOurOwnReopen = NO;
static CFAbsoluteTime gLastOwnNotifHandledTime = 0;

// Built-in writable __DATA dispatch slot pointer for OnRevokeMsg (WeChat 4.1.7 / 4.1.8)
#if defined(__x86_64__)
static void **gRevokeDispatchSlot = NULL;
#endif
static BOOL gAntiRecallHookReady = NO;
static BOOL gAntiRecallStaticPatched = NO;

#if defined(__x86_64__)

static bool hooked_OnRevokeMsg(void *selfPtr, void *sysMsgPtr) {
    (void)selfPtr;
    (void)sysMsgPtr;
    // Return true so WeChat treats the incoming <sysmsg type="revokemsg"> as handled
    // without modifying or deleting the original message in the database/UI.
    return true;
}

static BOOL isDispatchPrologue(const uint8_t *p) {
    // movq disp32(%rip), %rax ; testq %rax, %rax ; je +2 ; jmpq *%rax
    return p[0] == 0x48 && p[1] == 0x8b && p[2] == 0x05 &&
           p[7] == 0x48 && p[8] == 0x85 && p[9] == 0xc0 &&
           p[10] == 0x74 && p[11] == 0x02 &&
           p[12] == 0xff && p[13] == 0xe0;
}

static void **scanImageForRevokeSlot(const struct mach_header_64 *hdr, intptr_t slide) {
    if (!hdr || hdr->magic != MH_MAGIC_64) return NULL;

    uintptr_t textStart = 0;
    size_t textSize = 0;
    uintptr_t dataStart = 0;
    size_t dataSize = 0;

    const uint8_t *cmdPtr = (const uint8_t *)(hdr + 1);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cmdPtr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__TEXT") == 0) {
                const struct section_64 *sect = (const struct section_64 *)(seg + 1);
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    if (strcmp(sect[j].sectname, "__text") == 0) {
                        textStart = (uintptr_t)sect[j].addr + (uintptr_t)slide;
                        textSize = (size_t)sect[j].size;
                    }
                }
            } else if (strcmp(seg->segname, "__DATA") == 0) {
                dataStart = (uintptr_t)seg->vmaddr + (uintptr_t)slide;
                dataSize = (size_t)seg->vmsize;
            }
        }
        cmdPtr += lc->cmdsize;
    }

    if (textStart == 0 || textSize < 1024 || dataStart == 0 || dataSize == 0) {
        return NULL;
    }

    const uint8_t *tb = (const uint8_t *)textStart;

    // Step 1: Locate isRevokeMsgType:
    // Mode A (4.1.7 / 4.1.8): dispatch slot prologue at -32 before 48 b8 "revokems"
    // Mode B (4.2.1+):        movzbl (%rdi), %eax (0f b6 07) at -31 before 48 b8 "revokems"
    static const uint8_t kRevokeMovabs[10] = {
        0x48, 0xb8, 'r', 'e', 'v', 'o', 'k', 'e', 'm', 's'
    };
    uintptr_t isRevokeAddr = 0;
    for (size_t i = 32; i + sizeof(kRevokeMovabs) <= textSize; i++) {
        if (tb[i] == 0x48 && tb[i + 1] == 0xb8 &&
            memcmp(tb + i, kRevokeMovabs, sizeof(kRevokeMovabs)) == 0) {
            if (isDispatchPrologue(tb + i - 32)) {
                isRevokeAddr = textStart + i - 32;
                break;
            }
            if (tb[i - 31] == 0x0f && tb[i - 30] == 0xb6 && tb[i - 29] == 0x07) {
                isRevokeAddr = textStart + i - 31;
                break;
            }
        }
    }

    if (isRevokeAddr == 0) {
        return NULL;
    }

    // Step 2: Find sysmsg dispatcher caller:
    // call isRevokeMsgType ; test al, al (84 c0) ; je rel32 (0f 84 ...)
    // followed (not by log call bf 02 / bf 03) by 4 call rel32 instructions,
    // where the 4th call target is OnRevokeMsg.
    for (size_t i = 0; i + 100 <= textSize; i++) {
        if (tb[i] != 0xe8) continue;
        int32_t rel = 0;
        memcpy(&rel, tb + i + 1, sizeof(rel));
        uintptr_t target = (textStart + i + 5) + (intptr_t)rel;
        if (target != isRevokeAddr) continue;

        const uint8_t *after = tb + i + 5;
        if (!(after[0] == 0x84 && after[1] == 0xc0 &&
              after[2] == 0x0f && after[3] == 0x84)) {
            continue;
        }
        // Skip logging branches (movl $2, %edi / movl $3, %edi)
        if (after[8] == 0xbf && (after[9] == 0x02 || after[9] == 0x03)) {
            continue;
        }

        uintptr_t calls[5] = {0};
        int callCount = 0;
        for (size_t k = 8; k < 90 && callCount < 4; k++) {
            if (after[k] == 0xe8) {
                int32_t crel = 0;
                memcpy(&crel, after + k + 1, sizeof(crel));
                uintptr_t ctgt = (textStart + i + 5 + k + 5) + (intptr_t)crel;
                if (ctgt >= textStart && ctgt + 14 <= textStart + textSize) {
                    calls[callCount++] = ctgt;
                }
            }
        }

        if (callCount == 4) {
            uintptr_t onRevokeAddr = calls[3];
            const uint8_t *fn = (const uint8_t *)onRevokeAddr;
            if (isDispatchPrologue(fn)) {
                int32_t slotDisp = 0;
                memcpy(&slotDisp, fn + 3, sizeof(slotDisp));
                uintptr_t slotAddr = (onRevokeAddr + 7) + (intptr_t)slotDisp;
                if (slotAddr >= dataStart && slotAddr + sizeof(void *) <= dataStart + dataSize) {
                    return (void **)slotAddr;
                }
            } else if (fn[0] == 0xb0 && fn[1] == 0x01 && fn[2] == 0xc3) {
                gAntiRecallStaticPatched = YES;
                return NULL;
            }
        }
    }

    return NULL;
}

static void applyAntiRecallState(BOOL enabled) {
    if (!gRevokeDispatchSlot) return;
    void *val = enabled ? (void *)&hooked_OnRevokeMsg : NULL;
    __atomic_store_n(gRevokeDispatchSlot, val, __ATOMIC_RELEASE);
}

static void initAntiRecallHookIfNeeded(void) {
    if (gAntiRecallHookReady || gAntiRecallStaticPatched) return;

    uint32_t count = _dyld_image_count();
    // Prefer wechat.dylib (WeChat 4.1.8+ / 4.2.x), fallback to main executable (WeChat 4.1.7)
    for (int pass = 0; pass < 2 && !gRevokeDispatchSlot && !gAntiRecallStaticPatched; pass++) {
        for (uint32_t i = 0; i < count; i++) {
            const char *name = _dyld_get_image_name(i);
            if (!name) continue;
            BOOL match = NO;
            if (pass == 0) {
                match = (strstr(name, "/wechat.dylib") != NULL);
            } else {
                match = (i == 0 || strstr(name, "/Contents/MacOS/WeChat") != NULL);
            }
            if (!match) continue;

            const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
            intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            void **slot = scanImageForRevokeSlot(hdr, slide);
            if (slot && *slot == NULL) {
                gRevokeDispatchSlot = slot;
                gAntiRecallHookReady = YES;
                break;
            }
            if (gAntiRecallStaticPatched) {
                break;
            }
        }
    }

    if (gAntiRecallHookReady) {
        NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
        BOOL enabled = ([defaults objectForKey:kAntiRecallEnabledKey] == nil)
                           ? YES
                           : [defaults boolForKey:kAntiRecallEnabledKey];
        applyAntiRecallState(enabled);
        NSLog(@"[WeChatHelper] Silent anti-recall hook installed (slot=%p, enabled=%d)",
              gRevokeDispatchSlot, enabled);
    } else if (gAntiRecallStaticPatched) {
        NSLog(@"[WeChatHelper] Static silent anti-recall patch detected and active.");
    } else {
        NSLog(@"[WeChatHelper] Silent anti-recall hook not active on this build; multi-open remains active.");
    }
}

#else
static void applyAntiRecallState(BOOL enabled) { (void)enabled; }
static void initAntiRecallHookIfNeeded(void) {}
#endif

// MARK: - Multi-Instance & Independent Window Focus Fix (zero Dobby)

@interface NSRunningApplication (WeChatHelperMultiInstance)
@end

@implementation NSRunningApplication (WeChatHelperMultiInstance)

+ (NSArray<NSRunningApplication *> *)wch_runningApplicationsWithBundleIdentifier:(NSString *)bundleIdentifier {
    NSString *mainId = [[NSBundle mainBundle] bundleIdentifier];
    if (bundleIdentifier && mainId && [bundleIdentifier isEqualToString:mainId]) {
        NSRunningApplication *current = [NSRunningApplication currentApplication];
        if (current) {
            return @[ current ];
        }
        return @[];
    }
    return [self wch_runningApplicationsWithBundleIdentifier:bundleIdentifier];
}

@end

@interface NSWorkspace (WeChatHelperFocusFix)
@end

@implementation NSWorkspace (WeChatHelperFocusFix)

- (void)wch_openApplicationAtURL:(NSURL *)applicationURL
                   configuration:(NSWorkspaceOpenConfiguration *)configuration
               completionHandler:(void (^)(NSRunningApplication *app, NSError *error))completionHandler {
    NSURL *selfURL = [[NSBundle mainBundle] bundleURL];
    BOOL isSelfApp = (applicationURL && selfURL &&
                      [[applicationURL standardizedURL].path isEqualToString:[selfURL standardizedURL].path]);
    BOOL wantsNewInstance = (configuration && configuration.createsNewApplicationInstance);

    if (isSelfApp && !wantsNewInstance) {
        // WeChat calls openApplicationAtURL: on its own .app bundle when clicking the
        // menu bar status icon or bringing itself to front. LaunchServices always activates
        // the first (primary) instance for a given bundle path, which causes the main window
        // to pop up together with the secondary instance. Activate ONLY the current PID.
        dispatch_async(dispatch_get_main_queue(), ^{
            [NSApp unhide:nil];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            [[NSRunningApplication currentApplication]
                activateWithOptions:NSApplicationActivateIgnoringOtherApps];
            [NSApp activateIgnoringOtherApps:YES];
#pragma clang diagnostic pop
            if (@available(macOS 14.0, *)) {
                [NSApp activate];
            }
            if (completionHandler) {
                completionHandler([NSRunningApplication currentApplication], nil);
            }
        });
        return;
    }

    [self wch_openApplicationAtURL:applicationURL
                     configuration:configuration
                 completionHandler:completionHandler];
}

@end

// MARK: - Per-Instance Notification Isolation (UNUserNotificationCenter)

static NSMutableSet<NSString *> *gSwizzledNotifDelegateClasses = nil;
static NSMutableSet<NSString *> *gSwizzledAppDelegateClasses = nil;

static BOOL hasAnyVisibleMainWindow(void) {
    for (NSWindow *win in [NSApp windows]) {
        if ([win isVisible] && ![win isMiniaturized] && win.frame.size.width > 100 && win.frame.size.height > 100) {
            return YES;
        }
    }
    return NO;
}

static void hookAppDelegateReopenIfNeeded(void) {
    id<NSApplicationDelegate> delegate = [NSApp delegate];
    if (!delegate) return;
    Class cls = [delegate class];
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gSwizzledAppDelegateClasses = [NSMutableSet set];
    });
    @synchronized(gSwizzledAppDelegateClasses) {
        NSString *clsName = NSStringFromClass(cls);
        if (!clsName || [gSwizzledAppDelegateClasses containsObject:clsName]) return;

        SEL origSel = @selector(applicationShouldHandleReopen:hasVisibleWindows:);
        Method origMethod = class_getInstanceMethod(cls, origSel);
        if (!origMethod) return;

        IMP origIMP = method_getImplementation(origMethod);
        typedef BOOL (*OrigReopenFn)(id, SEL, NSApplication *, BOOL);
        OrigReopenFn origFn = (OrigReopenFn)origIMP;

        IMP newIMP = imp_implementationWithBlock(^BOOL(id selfObj, NSApplication *sender, BOOL flag) {
            CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
            if (!gAllowOurOwnReopen && now < gSuppressReopenUntil) {
                NSLog(@"[WeChatHelper] Suppressed unwanted reopen on myPid=%d", (int)getpid());
                return NO;
            }
            if (!gAllowOurOwnReopen) {
                gHadVisibleWindowBeforeReopen = flag || hasAnyVisibleMainWindow();
                gLastReopenTime = now;
            }
            return origFn(selfObj, origSel, sender, flag);
        });

        method_setImplementation(origMethod, newIMP);
        [gSwizzledAppDelegateClasses addObject:clsName];
        NSLog(@"[WeChatHelper] AppDelegate reopen guard installed on %@", clsName);
    }
}

static void suppressUnwantedPrimaryWake(void) {
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    gSuppressReopenUntil = now + 1.5;

    // If usernoted just reopened our window from closed state, hide/close it back immediately.
    if (now - gLastReopenTime < 1.5 && !gHadVisibleWindowBeforeReopen) {
        for (NSWindow *win in [NSApp windows]) {
            if ([win isVisible] && win.frame.size.width > 100) {
                [win orderOut:nil];
            }
        }
        [NSApp hide:nil];
    } else if (now - gLastBecameActiveTime < 2.0) {
        [NSApp hide:nil];
    }
}

static void activateCurrentInstanceOnly(void) {
    [NSApp unhide:nil];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    [[NSRunningApplication currentApplication]
        activateWithOptions:NSApplicationActivateIgnoringOtherApps];
    [NSApp activateIgnoringOtherApps:YES];
#pragma clang diagnostic pop
    if (@available(macOS 14.0, *)) {
        [NSApp activate];
    }
}

static void hookNotificationDelegateClass(Class cls) {
    if (!cls) return;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gSwizzledNotifDelegateClasses = [NSMutableSet set];
    });
    @synchronized(gSwizzledNotifDelegateClasses) {
        NSString *clsName = NSStringFromClass(cls);
        if (!clsName || [gSwizzledNotifDelegateClasses containsObject:clsName]) return;

        SEL origSel = @selector(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:);
        Method origMethod = class_getInstanceMethod(cls, origSel);
        if (!origMethod) return;

        IMP origIMP = method_getImplementation(origMethod);
        typedef void (*OrigFn)(id, SEL, UNUserNotificationCenter *, UNNotificationResponse *, void (^)(void));
        OrigFn origFn = (OrigFn)origIMP;

        IMP newIMP = imp_implementationWithBlock(^(id selfObj,
                                                   UNUserNotificationCenter *center,
                                                   UNNotificationResponse *response,
                                                   void (^completionHandler)(void)) {
            int myPid = (int)getpid();
            NSNumber *senderPid = response.notification.request.content.userInfo[kNotifSenderPidKey];
            int targetPid = senderPid ? senderPid.intValue : myPid;
            NSLog(@"[WeChatHelper] Notif click: myPid=%d senderPid=%@", myPid, senderPid);

            // Always broadcast the true owning PID to ALL WeChat instances so that:
            // - the primary PID (which macOS usernoted wakes via LaunchServices) suppresses/hides itself if targetPid != primaryPid
            // - the true owning PID activates itself cleanly even if usernoted delivered the XPC callback to a different PID
            NSString *targetPidStr = [NSString stringWithFormat:@"%d", targetPid];
            [[NSDistributedNotificationCenter defaultCenter]
                postNotificationName:kNotifRelayName
                              object:targetPidStr
                            userInfo:nil
                  deliverImmediately:YES];

            if (targetPid != myPid) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    suppressUnwantedPrimaryWake();
                });
                if (completionHandler) {
                    completionHandler();
                }
                return;
            }

            // Notification belongs to THIS process; handle normally and bring ONLY this window forward.
            gLastOwnNotifHandledTime = CFAbsoluteTimeGetCurrent();
            origFn(selfObj, origSel, center, response, completionHandler);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.05 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                activateCurrentInstanceOnly();
            });
        });

        method_setImplementation(origMethod, newIMP);
        [gSwizzledNotifDelegateClasses addObject:clsName];
        NSLog(@"[WeChatHelper] Notification click filter installed on %@", clsName);
    }
}

static void setupNotificationRelayObserver(void) {
    // Observe ALL relay broadcasts (object:nil) so non-target instances (especially the primary
    // PID woken by macOS usernoted) can immediately suppress/hide themselves!
    [[NSDistributedNotificationCenter defaultCenter]
        addObserverForName:kNotifRelayName
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
        NSString *targetStr = [note.object isKindOfClass:[NSString class]] ? (NSString *)note.object : nil;
        if (!targetStr || targetStr.length == 0) return;
        int targetPid = [targetStr intValue];
        int myPid = (int)getpid();
        if (targetPid <= 0) return;

        if (targetPid != myPid) {
            NSLog(@"[WeChatHelper] Suppressing non-target myPid=%d for targetPid=%d", myPid, targetPid);
            suppressUnwantedPrimaryWake();
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.12 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                if (CFAbsoluteTimeGetCurrent() < gSuppressReopenUntil && [NSApp isActive]) {
                    [NSApp hide:nil];
                }
            });
            return;
        }

        NSLog(@"[WeChatHelper] Received notif relay for myPid=%d", myPid);
        CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
        // If we didn't already receive didReceiveNotificationResponse directly,
        // ask WeChat's own app delegate to reopen/show its main window.
        if (now - gLastOwnNotifHandledTime > 1.0) {
            id<NSApplicationDelegate> appDelegate = [NSApp delegate];
            if (appDelegate && [appDelegate respondsToSelector:@selector(applicationShouldHandleReopen:hasVisibleWindows:)]) {
                gAllowOurOwnReopen = YES;
                [appDelegate applicationShouldHandleReopen:NSApp hasVisibleWindows:NO];
                gAllowOurOwnReopen = NO;
            }
        }
        activateCurrentInstanceOnly();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            activateCurrentInstanceOnly();
        });
    }];

    [[NSNotificationCenter defaultCenter]
        addObserverForName:NSApplicationDidBecomeActiveNotification
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
        (void)note;
        CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
        if (now < gSuppressReopenUntil) {
            [NSApp hide:nil];
            return;
        }
        gLastBecameActiveTime = now;
    }];
}

@interface UNUserNotificationCenter (WeChatHelperIsolation)
@end

@implementation UNUserNotificationCenter (WeChatHelperIsolation)

- (void)wch_addNotificationRequest:(UNNotificationRequest *)request
             withCompletionHandler:(void (^)(NSError *error))completionHandler {
    if (request && request.content) {
        UNMutableNotificationContent *mc = [request.content mutableCopy];
        if (mc) {
            NSMutableDictionary *ui = mc.userInfo
                                          ? [mc.userInfo mutableCopy]
                                          : [NSMutableDictionary dictionary];
            ui[kNotifSenderPidKey] = @((int)getpid());
            mc.userInfo = ui;
            request = [UNNotificationRequest requestWithIdentifier:request.identifier
                                                           content:mc
                                                           trigger:request.trigger];
        }
    }
    [self wch_addNotificationRequest:request withCompletionHandler:completionHandler];
}

- (void)wch_setDelegate:(id<UNUserNotificationCenterDelegate>)delegate {
    if (delegate) {
        hookNotificationDelegateClass([delegate class]);
    }
    [self wch_setDelegate:delegate];
}

@end

// MARK: - Menu Controller

@interface WeChatHelperMenuController : NSObject
@property (nonatomic, strong) NSMenuItem *topMenuItem;
@property (nonatomic, strong) NSMenuItem *antiRecallItem;
@property (nonatomic, strong) NSMenuItem *statusItem;
@end

@implementation WeChatHelperMenuController

+ (instancetype)shared {
    static WeChatHelperMenuController *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[WeChatHelperMenuController alloc] init];
    });
    return instance;
}

- (void)installMenuIfNeeded {
    NSMenu *mainMenu = [NSApp mainMenu];
    if (!mainMenu) return;

    if (self.topMenuItem && [mainMenu indexOfItem:self.topMenuItem] != NSNotFound) {
        [self refreshMenuState];
        return;
    }

    NSMenuItem *menuItem = [[NSMenuItem alloc] initWithTitle:@"微信增强" action:nil keyEquivalent:@""];
    NSMenu *submenu = [[NSMenu alloc] initWithTitle:@"微信增强"];

    NSMenuItem *newInstanceItem = [[NSMenuItem alloc] initWithTitle:@"登录新微信（多开）"
                                                             action:@selector(openNewWeChatInstance:)
                                                      keyEquivalent:@"N"];
    newInstanceItem.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    newInstanceItem.target = self;
    [submenu addItem:newInstanceItem];

    [submenu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *antiRecallItem = [[NSMenuItem alloc] initWithTitle:@"静默防撤回"
                                                            action:@selector(toggleAntiRecall:)
                                                     keyEquivalent:@""];
    antiRecallItem.target = self;
    [submenu addItem:antiRecallItem];
    self.antiRecallItem = antiRecallItem;

    NSMenuItem *statusItem = [[NSMenuItem alloc] initWithTitle:@"防撤回状态：检测中..."
                                                        action:nil
                                                 keyEquivalent:@""];
    statusItem.enabled = NO;
    [submenu addItem:statusItem];
    self.statusItem = statusItem;

    menuItem.submenu = submenu;
    [mainMenu addItem:menuItem];
    self.topMenuItem = menuItem;

    [self refreshMenuState];
}

- (void)refreshMenuState {
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    BOOL enabled = ([defaults objectForKey:kAntiRecallEnabledKey] == nil)
                       ? YES
                       : [defaults boolForKey:kAntiRecallEnabledKey];
    if (gAntiRecallHookReady) {
        self.antiRecallItem.enabled = YES;
        self.antiRecallItem.state = enabled ? NSControlStateValueOn : NSControlStateValueOff;
        self.statusItem.title = enabled ? @"防撤回状态：已生效（对方撤回将被静默拦截）"
                                        : @"防撤回状态：已暂停";
    } else if (gAntiRecallStaticPatched) {
        self.antiRecallItem.enabled = NO;
        self.antiRecallItem.state = NSControlStateValueOn;
        self.statusItem.title = @"防撤回状态：已生效（静态补丁）";
    } else {
        self.antiRecallItem.enabled = NO;
        self.antiRecallItem.state = NSControlStateValueOff;
        self.statusItem.title = @"防撤回状态：未适配当前微信版本";
    }
}

- (void)openNewWeChatInstance:(id)sender {
    (void)sender;
    NSURL *appURL = [[NSBundle mainBundle] bundleURL];
    if (!appURL) {
        appURL = [NSURL fileURLWithPath:@"/Applications/WeChat.app"];
    }
    NSWorkspaceOpenConfiguration *config = [NSWorkspaceOpenConfiguration configuration];
    config.createsNewApplicationInstance = YES;
    [[NSWorkspace sharedWorkspace] openApplicationAtURL:appURL
                                          configuration:config
                                      completionHandler:^(NSRunningApplication *app, NSError *error) {
        (void)app;
        if (error) {
            NSLog(@"[WeChatHelper] openApplicationAtURL failed: %@", error);
            NSTask *task = [[NSTask alloc] init];
            task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/open"];
            task.arguments = @[ @"-n", appURL.path ];
            [task launchAndReturnError:nil];
        }
    }];
}

- (void)toggleAntiRecall:(id)sender {
    (void)sender;
    if (!gAntiRecallHookReady) return;
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    BOOL current = ([defaults objectForKey:kAntiRecallEnabledKey] == nil)
                       ? YES
                       : [defaults boolForKey:kAntiRecallEnabledKey];
    BOOL next = !current;
    [defaults setBool:next forKey:kAntiRecallEnabledKey];
    [defaults synchronize];
    applyAntiRecallState(next);
    [self refreshMenuState];
}

@end

static void swizzleMultiInstance(void) {
    Class cls = [NSRunningApplication class];
    Method orig = class_getClassMethod(cls, @selector(runningApplicationsWithBundleIdentifier:));
    Method swiz = class_getClassMethod(cls, @selector(wch_runningApplicationsWithBundleIdentifier:));
    if (orig && swiz) {
        method_exchangeImplementations(orig, swiz);
        NSLog(@"[WeChatHelper] Multi-instance swizzle installed.");
    }

    Class wsCls = [NSWorkspace class];
    Method wsOrig = class_getInstanceMethod(wsCls, @selector(openApplicationAtURL:configuration:completionHandler:));
    Method wsSwiz = class_getInstanceMethod(wsCls, @selector(wch_openApplicationAtURL:configuration:completionHandler:));
    if (wsOrig && wsSwiz) {
        method_exchangeImplementations(wsOrig, wsSwiz);
        NSLog(@"[WeChatHelper] Independent focus swizzle installed.");
    }

    Class unCls = [UNUserNotificationCenter class];
    if (unCls) {
        Method addOrig = class_getInstanceMethod(unCls, @selector(addNotificationRequest:withCompletionHandler:));
        Method addSwiz = class_getInstanceMethod(unCls, @selector(wch_addNotificationRequest:withCompletionHandler:));
        if (addOrig && addSwiz) {
            method_exchangeImplementations(addOrig, addSwiz);
        }
        Method delOrig = class_getInstanceMethod(unCls, @selector(setDelegate:));
        Method delSwiz = class_getInstanceMethod(unCls, @selector(wch_setDelegate:));
        if (delOrig && delSwiz) {
            method_exchangeImplementations(delOrig, delSwiz);
        }
        NSLog(@"[WeChatHelper] Notification isolation swizzle installed.");
    }
}

__attribute__((constructor))
static void WeChatHelperInit(void) {
    @autoreleasepool {
        swizzleMultiInstance();
        initAntiRecallHookIfNeeded();
        setupNotificationRelayObserver();

        [[NSNotificationCenter defaultCenter]
            addObserverForName:NSApplicationDidFinishLaunchingNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            (void)note;
            initAntiRecallHookIfNeeded();
            hookAppDelegateReopenIfNeeded();
            id<UNUserNotificationCenterDelegate> notifDelegate = [[UNUserNotificationCenter currentNotificationCenter] delegate];
            if (notifDelegate) {
                hookNotificationDelegateClass([notifDelegate class]);
            }
            [[WeChatHelperMenuController shared] installMenuIfNeeded];
            // Qt may rebuild the menu bar shortly after launch; ensure our menu stays attached
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                initAntiRecallHookIfNeeded();
                hookAppDelegateReopenIfNeeded();
                [[WeChatHelperMenuController shared] installMenuIfNeeded];
            });
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                [[WeChatHelperMenuController shared] installMenuIfNeeded];
            });
        }];
    }
}
