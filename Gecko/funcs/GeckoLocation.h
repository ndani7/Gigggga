//
//  GeckoLocation.h
//  Gecko-from-Gecko
//
//  Thin wrapper around the private CLSimulationManager API used by the
//  udevsharold locsim tool and by Gecko's location_sim.m.
//

#ifndef GeckoLocation_h
#define GeckoLocation_h

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Which location-simulation class/ABI is available in this process.
bool gecko_locationsim_available(void);

/// Set a system-wide simulated location. Returns 0 on success, negative on error.
int gecko_locationsim_start(double latitude, double longitude);

/// Stop and clear the simulated location. Returns 0 on success.
int gecko_locationsim_stop(void);

/// Human-readable last error (never NULL).
const char *gecko_locationsim_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* GeckoLocation_h */
