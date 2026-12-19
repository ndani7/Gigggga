import SwiftUI
import Foundation

/// Gecko-style location spoofing screen.
/// Uses the same private CoreLocation CLSimulationManager API that Gecko's
/// location_sim.m uses (and that udevsharold/locsim documents).
struct GeckoLocationToolsView: View {
    @StateObject private var network = GeckoNetworkModel()
    @State private var latitude = ""
    @State private var longitude = ""
    @State private var status = "No simulated location"
    @State private var busy = false

    var body: some View {
        Form {
            Section {
                TextField("Latitude, e.g. 48.8566", text: $latitude)
                    .keyboardType(.numbersAndPunctuation)
                TextField("Longitude, e.g. 2.3522", text: $longitude)
                    .keyboardType(.numbersAndPunctuation)
                Button {
                    Task { await useExitIPLocation() }
                } label: {
                    Label(network.busy ? "Reading exit IP…" : "Use my exit IP's location", systemImage: "location.magnifyingglass")
                }
                .disabled(network.busy)
            } header: {
                Text("Coordinates")
            } footer: {
                Text("Gecko compared its identity country with the exit country and could set the position directly or from the exit IP.")
            }

            Section {
                Button {
                    start()
                } label: {
                    Label("Start GPS Spoof", systemImage: "location.fill")
                }
                .disabled(busy)
                Button(role: .destructive) {
                    stop()
                } label: {
                    Label("Stop Spoof", systemImage: "location.slash")
                }
                .disabled(busy)
                Text(status).font(.footnote).foregroundStyle(.secondary)
            } header: {
                Text("Simulation")
            } footer: {
                Text("Uses CLSimulationManager with the com.apple.locationd.simulation entitlement. Gecko's paid build did this through a host-injection path; this fork calls the same private API in-process. iOS may reset the location — press Start again if it does.")
            }

            if let info = network.ipInfo, let lat = info.latitude, let lon = info.longitude {
                Section("Exit IP") {
                    LabeledContent("Location", value: "\(lat), \(lon)")
                    LabeledContent("City", value: info.city ?? "unknown")
                    LabeledContent("Country", value: info.country ?? "unknown")
                }
            }
        }
        .navigationTitle("GPS Spoofing")
    }

    private func start() {
        guard let lat = Double(latitude), let lon = Double(longitude),
              (-90.0...90.0).contains(lat), (-180.0...180.0).contains(lon) else {
            status = "latitude must be -90...90, longitude -180...180"
            return
        }
        if !gecko_locationsim_available() {
            status = "CLSimulationManager unavailable in this process"
            return
        }
        let rc = gecko_locationsim_start(lat, lon)
        if rc == 0 {
            GeckoLocalServer.shared.gpsActive = true
            status = "Location spoofed to \(lat), \(lon)"
        } else {
            status = "GPS spoof failed (\(rc)): \(String(cString: gecko_locationsim_last_error()))"
        }
    }

    private func stop() {
        let rc = gecko_locationsim_stop()
        if rc == 0 { GeckoLocalServer.shared.gpsActive = false }
        status = rc == 0 ? "Simulation stopped" : "Stop failed (\(rc)): \(String(cString: gecko_locationsim_last_error()))"
    }

    private func useExitIPLocation() async {
        await network.refreshIPInfo()
        guard let info = network.ipInfo, let lat = info.latitude, let lon = info.longitude else {
            status = "Could not resolve exit IP coordinates"
            return
        }
        latitude = String(format: "%.6f", lat)
        longitude = String(format: "%.6f", lon)
        status = "Filled coordinates from exit IP"
    }
}
