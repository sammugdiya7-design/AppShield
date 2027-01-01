import Foundation
import SwiftUI

struct SampleConfig: Decodable {
    let version: String
    let checksum: Int
}

@main
struct IosSampleAppApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct ContentView: View {
    @State private var statusText = "APPSHIELD_IOS_READY"
    @State private var counter = UserDefaults.standard.integer(forKey: "appshield_ios_counter")
    @State private var configSummary = ContentView.loadConfigSummary()

    private static func loadConfigSummary() -> String {
        guard let url = Bundle.main.url(forResource: "SampleConfig", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let cfg = try? JSONDecoder().decode(SampleConfig.self, from: data) else {
            return "config=MISSING"
        }
        return "config=\(cfg.version) checksum=\(cfg.checksum)"
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                Text(statusText)
                    .accessibilityIdentifier("status_label")
                Text(configSummary)
                    .accessibilityIdentifier("config_label")
                Text("count=\(counter)")
                    .accessibilityIdentifier("counter_label")
                Button("Run Action") {
                    statusText = "APPSHIELD_IOS_ACTION_OK"
                }
                .accessibilityIdentifier("action_button")
                Button("Increment") {
                    counter += 1
                    UserDefaults.standard.set(counter, forKey: "appshield_ios_counter")
                }
                .accessibilityIdentifier("increment_button")
                NavigationLink("Open Details") {
                    DetailView(counter: counter)
                }
                .accessibilityIdentifier("details_link")
            }
            .navigationTitle("AppShield Sample")
            .onAppear {
                print("APPSHIELD_IOS_SAMPLE_READY \(configSummary) count=\(counter)")
            }
        }
    }
}

struct DetailView: View {
    let counter: Int

    var body: some View {
        VStack(spacing: 12) {
            Text("APPSHIELD_IOS_DETAIL_OK")
                .accessibilityIdentifier("detail_label")
            Text("detail_count=\(counter)")
                .accessibilityIdentifier("detail_count_label")
        }
        .navigationTitle("Details")
    }
}
