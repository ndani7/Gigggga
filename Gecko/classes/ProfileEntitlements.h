#import <Foundation/Foundation.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

// Reads the XML entitlements slot directly from an installed Mach-O code
// signature. This avoids private signing APIs and works for thin or fat files.
NSDictionary * _Nullable gecko_entitlements_for_executable(NSString *path);
NSDictionary * _Nullable gecko_entitlements_for_pid(pid_t pid);

// Enumerates user-installed applications (App Store / sideloaded) through
// LSApplicationWorkspace. Apple's own applications and this process itself
// are excluded. Each entry maps "bundleIdentifier" and "name" to NSString.
NSArray<NSDictionary<NSString *, NSString *> *> *gecko_installed_user_apps(void);

NS_ASSUME_NONNULL_END
