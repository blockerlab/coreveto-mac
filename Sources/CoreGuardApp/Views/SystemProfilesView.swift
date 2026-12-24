import AppKit
import CorePolicy
import SwiftUI
import UniformTypeIdentifiers

/// Embeddable Profile Hardening section folded inside `Protection & Cooldown`
/// (replaces the standalone `System Profiles` sidebar destination).
struct ProfileHardeningSection: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var selectedRecoveryCardData: Data?
    @State private var selectedRecoveryFileName: String = ""
    @State private var decryptPassphrase: String = ""
    @State private var decryptError: String?
    @State private var decryptedPayload: ProfileRecoveryCardPayload?
    @State private var showDecryptSheet: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Optional macOS configuration profiles adding native Safari DoH and password-locked browser policies inside System Settings.")
                .font(.caption)
                .foregroundStyle(.secondary)

            MobileConfigProtectionSection(viewModel: viewModel, kinds: [.dns, .browsers])

            HStack(alignment: .center, spacing: 12) {
                Image(systemName: "doc.text.magnifyingglass")
                    .font(.title3)
                    .foregroundStyle(.indigo)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Offline Encrypted Recovery Card")
                        .font(.subheadline.weight(.semibold))
                    Text("Decrypt a saved passphrase-locked card to recover profile removal passwords even if CoreVeto is removed.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Decrypt Saved Card…") {
                    openRecoveryCardPicker()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(10)
            .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
        }
        .sheet(isPresented: $showDecryptSheet) {
            recoveryDecryptSheet
        }
    }

    private var recoveryDecryptSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Decrypt Profile Recovery Card", systemImage: "key.fill")
                .font(.headline)
            Text("File: \(selectedRecoveryFileName)")
                .font(.caption)
                .foregroundStyle(.secondary)

            if let payload = decryptedPayload {
                decryptedPasswordBox(title: "DNS Profile Removal Password", code: payload.dnsRemovalPasscode)
                decryptedPasswordBox(title: "Browser Profile Removal Password", code: payload.browserRemovalPasscode)
            } else {
                SecureField("Enter recovery passphrase", text: $decryptPassphrase)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(runDecrypt)
                if let decryptError {
                    Text(decryptError)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }

            HStack {
                Button("Open Profiles Settings") {
                    viewModel.openProfilesSettings()
                }
                .buttonStyle(.bordered)
                Spacer()
                Button("Close") {
                    showDecryptSheet = false
                    decryptPassphrase = ""
                    decryptError = nil
                    decryptedPayload = nil
                    selectedRecoveryCardData = nil
                }
                .buttonStyle(.bordered)

                if decryptedPayload == nil {
                    Button("Decrypt Passwords") {
                        runDecrypt()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(decryptPassphrase.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    @ViewBuilder
    private func decryptedPasswordBox(title: String, code: String?) -> some View {
        GroupBox {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.caption.weight(.semibold))
                    Text(code?.isEmpty == false ? code! : "Not present in this recovery card")
                        .font(.system(.callout, design: .monospaced).weight(.semibold))
                        .textSelection(.enabled)
                        .foregroundStyle(code?.isEmpty == false ? .primary : .secondary)
                }
                Spacer()
                if let code, !code.isEmpty {
                    Button("Copy") {
                        viewModel.copyToPasteboard(code)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
            }
            .padding(.vertical, 2)
        }
    }

    private func openRecoveryCardPicker() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.title = "Select Encrypted Profile Recovery Card"
        if viewModel.isICloudDriveAvailable {
            let folder = CoreGuardViewModel.iCloudDriveRootURL.appendingPathComponent("CoreGuard", isDirectory: true)
            if FileManager.default.fileExists(atPath: folder.path) {
                panel.directoryURL = folder
            }
        }
        if panel.runModal() == .OK, let url = panel.url, let data = try? Data(contentsOf: url) {
            selectedRecoveryCardData = data
            selectedRecoveryFileName = url.lastPathComponent
            decryptPassphrase = ""
            decryptError = nil
            decryptedPayload = nil
            showDecryptSheet = true
        }
    }

    private func runDecrypt() {
        guard let data = selectedRecoveryCardData else { return }
        do {
            decryptedPayload = try viewModel.decryptRecoveryCard(from: data, passphrase: decryptPassphrase)
            decryptError = nil
        } catch {
            decryptError = error.localizedDescription
        }
    }
}
