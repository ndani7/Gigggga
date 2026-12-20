import SwiftUI

// MARK: - Gecko visual language

enum GeckoTheme {
    static let background = Color(red: 0.012, green: 0.038, blue: 0.034)
    static let surface = Color(red: 0.031, green: 0.083, blue: 0.069)
    static let surfaceRaised = Color(red: 0.048, green: 0.123, blue: 0.101)
    static let line = Color(red: 0.35, green: 0.95, blue: 0.67).opacity(0.18)
    static let accent = Color(red: 0.38, green: 0.97, blue: 0.66)
    static let cyan = Color(red: 0.20, green: 0.78, blue: 0.88)
    static let text = Color(red: 0.92, green: 0.98, blue: 0.94)
    static let muted = Color(red: 0.49, green: 0.66, blue: 0.59)
    static let warning = Color(red: 1.0, green: 0.73, blue: 0.34)
}

/// A clean Gecko dashboard layered on top of the proven open-source kernel engine.
/// The legacy all-tools screen remains available from the Tools tab.
struct GeckoHomeView: View {
    @ObservedObject private var mgr = GeckoManager.shared
    @ObservedObject private var profiles = ProfileStore.shared
    @StateObject private var network = GeckoNetworkModel()
    @State private var showSettings = false
    @State private var hasOffsets = true

    var body: some View {
        NavigationStack {
            ZStack {
                GeckoTheme.background.ignoresSafeArea()

                Circle()
                    .fill(GeckoTheme.accent.opacity(0.11))
                    .frame(width: 360, height: 360)
                    .blur(radius: 100)
                    .offset(x: 130, y: -310)
                    .allowsHitTesting(false)

                ScrollView(showsIndicators: false) {
                    VStack(alignment: .leading, spacing: 22) {
                        header
                        hero
                        engineCard
                        workspace
                        systemCard
                    }
                    .padding(.horizontal, 18)
                    .padding(.top, 10)
                    .padding(.bottom, 32)
                }
            }
            .toolbar(.hidden, for: .navigationBar)
            .sheet(isPresented: $showSettings) {
                SettingsView(mgr: mgr, hasoffsets: $hasOffsets)
            }
            .task { await network.refreshIPInfo() }
        }
    }

    // MARK: Header

    private var header: some View {
        HStack(spacing: 12) {
            Image("gecko-logo")
                .resizable()
                .scaledToFit()
                .frame(width: 44, height: 44)
                .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).stroke(GeckoTheme.accent.opacity(0.35), lineWidth: 1))

            VStack(alignment: .leading, spacing: 1) {
                Text("GECKO")
                    .font(.system(size: 18, weight: .heavy, design: .rounded))
                    .tracking(2.4)
                    .foregroundStyle(GeckoTheme.text)
                Text("identity lab")
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .foregroundStyle(GeckoTheme.muted)
            }

            Spacer()

            Button {
                showSettings = true
            } label: {
                Image(systemName: "gearshape.fill")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(GeckoTheme.text)
                    .frame(width: 42, height: 42)
                    .background(GeckoTheme.surfaceRaised, in: Circle())
                    .overlay(Circle().stroke(GeckoTheme.line, lineWidth: 1))
            }
            .accessibilityLabel("Settings")
        }
    }

    // MARK: Hero

    private var hero: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Own your\nexit.")
                .font(.system(size: 43, weight: .heavy, design: .rounded))
                .foregroundStyle(GeckoTheme.text)
                .lineSpacing(-5)

            Text("A clean identity layer for the apps that know too much.")
                .font(.system(size: 14, weight: .medium, design: .rounded))
                .foregroundStyle(GeckoTheme.muted)
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 7) {
                Circle()
                    .fill(mgr.dsready ? GeckoTheme.accent : GeckoTheme.muted.opacity(0.55))
                    .frame(width: 7, height: 7)
                Text(mgr.dsready ? "Kernel online" : "Kernel offline")
                    .font(.system(size: 12, weight: .semibold, design: .rounded))
                    .foregroundStyle(mgr.dsready ? GeckoTheme.accent : GeckoTheme.muted)
                Text("·")
                    .foregroundStyle(GeckoTheme.muted.opacity(0.6))
                Text("Exit \(network.publicIP)")
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .foregroundStyle(GeckoTheme.muted)
                    .lineLimit(1)
            }
            .padding(.top, 2)
        }
    }

    // MARK: Engine

    private var engineCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("ENGINE")
                        .font(.system(size: 10, weight: .bold, design: .rounded))
                        .tracking(1.8)
                        .foregroundStyle(GeckoTheme.muted)
                    Text(engineTitle)
                        .font(.system(size: 21, weight: .bold, design: .rounded))
                        .foregroundStyle(GeckoTheme.text)
                }
                Spacer()
                Image(systemName: mgr.dsready ? "bolt.shield.fill" : "bolt.shield")
                    .font(.system(size: 24, weight: .semibold))
                    .foregroundStyle(mgr.dsready ? GeckoTheme.accent : GeckoTheme.muted)
            }

            Text(engineDetail)
                .font(.system(size: 13, weight: .medium, design: .rounded))
                .foregroundStyle(GeckoTheme.muted)

            if mgr.dsrunning {
                ProgressView(value: max(0, min(1, mgr.dsprogress)))
                    .tint(GeckoTheme.accent)
            }

            HStack(spacing: 10) {
                Button {
                    mgr.run()
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: mgr.dsrunning ? "hourglass" : "play.fill")
                        Text(mgr.dsrunning ? "Starting…" : (mgr.dsready ? (mgr.appActionEnvironmentReady ? "Engine ready" : "Prepare access") : "Run exploit"))
                    }
                    .font(.system(size: 14, weight: .bold, design: .rounded))
                    .foregroundStyle(GeckoTheme.background)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 13)
                    .background(
                        LinearGradient(colors: [GeckoTheme.accent, GeckoTheme.cyan],
                                       startPoint: .leading, endPoint: .trailing),
                        in: RoundedRectangle(cornerRadius: 14, style: .continuous)
                    )
                }
                .disabled(mgr.dsrunning || (mgr.dsready && mgr.appActionEnvironmentReady))
                .opacity((mgr.dsrunning || (mgr.dsready && mgr.appActionEnvironmentReady)) ? 0.55 : 1)

                if mgr.dsready {
                    Button {
                        mgr.respring()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 16, weight: .bold))
                            .foregroundStyle(GeckoTheme.accent)
                            .frame(width: 48, height: 46)
                            .background(GeckoTheme.surfaceRaised, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }
                    .accessibilityLabel("Respring")
                }
            }
        }
        .padding(18)
        .background(
            LinearGradient(colors: [GeckoTheme.surfaceRaised, GeckoTheme.surface],
                           startPoint: .topLeading, endPoint: .bottomTrailing),
            in: RoundedRectangle(cornerRadius: 24, style: .continuous)
        )
        .overlay(RoundedRectangle(cornerRadius: 24, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
    }

    private var engineTitle: String {
        if mgr.dsready { return "Engine online" }
        if mgr.dsrunning { return "Starting engine" }
        if mgr.dsfailed { return "Exploit failed" }
        return "Engine offline"
    }

    private var engineDetail: String {
        if mgr.dsready {
            return mgr.kernbase != 0 ? "Kernel read/write is live. Identity operations are unlocked." : "Kernel read/write is live."
        }
        if mgr.dsrunning { return "Preparing the exploit chain. This takes a few seconds." }
        if mgr.dsfailed { return "Open the logs for details, then retry." }
        return "Start the kernel engine to unlock profiles, files and tweaks."
    }

    // MARK: Workspace

    private var workspace: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("WORKSPACE")
                .font(.system(size: 10, weight: .bold, design: .rounded))
                .tracking(1.8)
                .foregroundStyle(GeckoTheme.muted)

            LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 12) {
                NavigationLink {
                    ProfileAppPickerView()
                } label: {
                    actionCard(icon: "person.2.fill", title: "Profiles",
                               subtitle: profiles.profiles.isEmpty ? "Fresh identities" : "\(profiles.profiles.count) saved",
                               tint: GeckoTheme.accent)
                }

                NavigationLink {
                    GeckoContainersView()
                } label: {
                    actionCard(icon: "square.stack.3d.up.fill", title: "Containers",
                               subtitle: "Cross-app identities",
                               tint: Color(red: 0.96, green: 0.56, blue: 0.78))
                }

                NavigationLink {
                    GeckoNetworkToolsView()
                } label: {
                    actionCard(icon: "globe.americas.fill", title: "Network",
                               subtitle: "IP · DNS · proxy", tint: GeckoTheme.cyan)
                }

                NavigationLink {
                    GeckoLocationToolsView()
                } label: {
                    actionCard(icon: "location.fill", title: "Location",
                               subtitle: "Spoof GPS", tint: Color(red: 0.98, green: 0.74, blue: 0.38))
                }

                NavigationLink {
                    ToolsView()
                } label: {
                    actionCard(icon: "wrench.and.screwdriver.fill", title: "Tools",
                               subtitle: "Files · tweaks", tint: Color(red: 0.72, green: 0.62, blue: 1.0))
                }

                NavigationLink {
                    GeckoAPIDocsView()
                } label: {
                    actionCard(icon: "server.rack", title: "Local API",
                               subtitle: "Port 8080 · device API", tint: Color(red: 0.47, green: 0.82, blue: 1.0))
                }
            }
        }
    }

    private func actionCard(icon: String, title: String, subtitle: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 18) {
            Image(systemName: icon)
                .font(.system(size: 20, weight: .bold))
                .foregroundStyle(tint)
                .frame(width: 38, height: 38)
                .background(tint.opacity(0.13), in: RoundedRectangle(cornerRadius: 11, style: .continuous))

            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 16, weight: .bold, design: .rounded))
                    .foregroundStyle(GeckoTheme.text)
                Text(subtitle)
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .foregroundStyle(GeckoTheme.muted)
                    .lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(15)
        .background(GeckoTheme.surface, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 20, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
    }

    // MARK: Status

    private var systemCard: some View {
        VStack(alignment: .leading, spacing: 13) {
            Text("SYSTEM")
                .font(.system(size: 10, weight: .bold, design: .rounded))
                .tracking(1.8)
                .foregroundStyle(GeckoTheme.muted)

            statusRow("Kernel", active: mgr.dsready, detail: mgr.kernbase == 0 ? nil : String(format: "0x%llx", mgr.kernbase))
            statusRow("VFS", active: mgr.vfsready)
            statusRow("Sandbox", active: mgr.sbxready)
            statusRow("RemoteCall", active: mgr.rcready)
        }
        .padding(16)
        .background(GeckoTheme.surface, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 20, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
    }

    private func statusRow(_ title: String, active: Bool, detail: String? = nil) -> some View {
        HStack(spacing: 9) {
            Circle()
                .fill(active ? GeckoTheme.accent : GeckoTheme.muted.opacity(0.35))
                .frame(width: 7, height: 7)
            Text(title)
                .font(.system(size: 13, weight: .semibold, design: .rounded))
                .foregroundStyle(GeckoTheme.text)
            Spacer()
            if let detail {
                Text(detail)
                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                    .foregroundStyle(GeckoTheme.muted)
            }
            Text(active ? "ready" : "off")
                .font(.system(size: 10, weight: .bold, design: .rounded))
                .foregroundStyle(active ? GeckoTheme.accent : GeckoTheme.muted.opacity(0.7))
        }
    }
}
