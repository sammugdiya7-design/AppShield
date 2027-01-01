import SwiftUI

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

    var body: some View {
        VStack(spacing: 16) {
            Text(statusText)
                .accessibilityIdentifier("status_label")
            Button("Run Action") {
                statusText = "APPSHIELD_IOS_ACTION_OK"
            }
            .accessibilityIdentifier("action_button")
        }
        .onAppear {
            print("APPSHIELD_IOS_SAMPLE_READY")
        }
    }
}
