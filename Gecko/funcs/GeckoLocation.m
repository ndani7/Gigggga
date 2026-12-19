//
//  GeckoLocation.m
//  Gecko-from-Gecko
//
//  Uses CoreLocation's private CLSimulationManager (the same class Apple's
//  developer tools use and the same class udevsharold/locsim calls). Requires
//  the com.apple.locationd.simulation entitlement in Config/Gecko.entitlements.
//

#import "GeckoLocation.h"
#import <Foundation/Foundation.h>
#import <CoreLocation/CoreLocation.h>
#import <objc/runtime.h>
#include <stdio.h>

// Private CoreLocation class used by Apple's developer location simulation.
// These decgeckotions mirror the ABI used by udevsharold/locsim.
@interface CLSimulationManager : NSObject
@property (nonatomic, assign) uint8_t locationDeliveryBehavior;
@property (nonatomic, assign) uint8_t locationRepeatBehavior;
- (void)stopLocationSimulation;
- (void)clearSimulatedLocations;
- (void)appendSimulatedLocation:(CLLocation *)location;
- (void)flush;
- (void)startLocationSimulation;
@end

static char kLastErrorMessage[512] = "no location-simulation error";

static void setLastError(NSString *message) {
    const char *utf8 = message.UTF8String ?: "unknown error";
    snprintf(kLastErrorMessage, sizeof(kLastErrorMessage), "%s", utf8);
}

const char *gecko_locationsim_last_error(void) {
    return kLastErrorMessage;
}

bool gecko_locationsim_available(void) {
    return objc_getClass("CLSimulationManager") != Nil;
}

int gecko_locationsim_start(double latitude, double longitude) {
    if (!(latitude >= -90.0 && latitude <= 90.0 && longitude >= -180.0 && longitude <= 180.0)) {
        setLastError(@"latitude must be -90...90 and longitude -180...180");
        return -1;
    }
    Class managerClass = objc_getClass("CLSimulationManager");
    if (managerClass == Nil) {
        setLastError(@"CLSimulationManager class unavailable");
        return -2;
    }
    @try {
        CLSimulationManager *manager = [[managerClass alloc] init];
        if (manager == nil) {
            setLastError(@"CLSimulationManager init failed");
            return -3;
        }
        manager.locationDeliveryBehavior = 1; // consider other factors
        manager.locationRepeatBehavior = 1;   // last location
        CLLocation *location = [[CLLocation alloc] initWithLatitude:latitude longitude:longitude];
        [manager stopLocationSimulation];
        [manager clearSimulatedLocations];
        [manager appendSimulatedLocation:location];
        [manager flush];
        [manager startLocationSimulation];
        setLastError(@"ok");
        return 0;
    } @catch (NSException *exception) {
        setLastError([NSString stringWithFormat:@"CLSimulationManager exception: %@", exception.reason]);
        return -4;
    }
}

int gecko_locationsim_stop(void) {
    Class managerClass = objc_getClass("CLSimulationManager");
    if (managerClass == Nil) {
        setLastError(@"CLSimulationManager class unavailable");
        return -2;
    }
    @try {
        CLSimulationManager *manager = [[managerClass alloc] init];
        if (manager == nil) {
            setLastError(@"CLSimulationManager init failed");
            return -3;
        }
        [manager stopLocationSimulation];
        [manager clearSimulatedLocations];
        [manager flush];
        setLastError(@"ok");
        return 0;
    } @catch (NSException *exception) {
        setLastError([NSString stringWithFormat:@"CLSimulationManager exception: %@", exception.reason]);
        return -4;
    }
}
