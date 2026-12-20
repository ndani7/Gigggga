//
//  gecko-Bridging-Header.h
//  gecko
//

@import UIKit;
#import <Foundation/Foundation.h>

int proc_listallpids(void *buffer, int buffersize);
int proc_name(int pid, void *buffer, uint32_t buffersize);
int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

#import "darksword.h"
#import "offsets.h"
#import "utils.h"
#import "apfs.h"
#import "vfs.h"
#import "sbx.h"
#import "rc.h"
#import "RemoteCall.h"
#import "iosurface_scan.h"
#import "ioreg_dump.h"
#import "camring.h"
#import "proc_walk_control.h"
#import "classes/ProfileEntitlements.h"
#import "funcs/GeckoLocation.h"

long FindCacheDataOffset(const char *mgKey);

@interface UIDevice(Private)
+ (BOOL)_hasHomeButton;
@end

void test(NSString *path);

NS_ASSUME_NONNULL_BEGIN

@interface VarCleanBridge : NSObject

+ (NSDictionary *)loadRulesNamed:(NSString *)resourceName
                        inBundle:(NSBundle *)bundle
                           error:(NSError * _Nullable * _Nullable)error;

+ (BOOL)probePathExists:(NSString *)path
            isDirectory:(BOOL *)isDirectory
              isSymlink:(BOOL *)isSymlink;

@end

NS_ASSUME_NONNULL_END
