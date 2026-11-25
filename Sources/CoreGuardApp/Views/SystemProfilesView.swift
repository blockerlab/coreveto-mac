import AppKit
import CorePolicy
import SwiftUI
import UniformTypeIdentifiers

struct SystemProfilesView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var selectedRecoveryCardData: Data?
    @State private var selectedRecoveryFileName: String = ""
    @State private var decryptPassphrase: String = ""
    @State private var decryptError: String?
    @State private var decryptedPayload: ProfileRecoveryCardPayload?
    @State private var showDecryptSheet: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("System Profiles")
                        .font(.title2.bold())
                    Text("Optional extra macOS-level configuration profiles that lock your DNS and browser policies inside System Settings.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                GroupBox {
                    HStack(alignment: .top, spacing: 12) {
                        Image(systemName: "checkmark.shield.fill")
                            .font(.title3)
                            .foregroundStyle(.green)
                        VStack(alignment: .leading, spacing: 6) {
                            Text("What Is Already Live vs What Profiles Add")
                                .font(.subheadline.weight(.semibold))
                            HStack(spacing: 8) {
                                SettingsBadgePill(text: "Already Live-Enforced", color: .green)
                                Text("Chrome, Edge, Brave, Firefox policies, website/keyword blocklists, network firewall, and macOS DNS resolver.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            HStack(spacing: 8) {
                                SettingsBadgePill(text: "Extra OS-Level Profile", color: .blue)
                                Text("Adds native Safari encrypted DNS-over-HTTPS (DNS profile) and OS-level System Settings password locks on Chrome/Edge/Brave core policies (Browser profile).")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                MobileConfigProtectionSection(viewModel: viewModel, kinds: [.dns, .browsers])

                GroupBox {
                    HStack(alignment: .top, spacing: 12) {
                        Image(systemName: "key.shield.fill")
                            .font(.title3)
                            .foregroundStyle(.blue)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Zero-Lockout Profile Protection")
                                .font(.subheadline.weight(.semibold))
                            Text("Installed profiles are sealed with randomly generated removal passwords. CoreGuard never deletes those removal passwords during uninstall if any CoreGuard profile still remains installed in System Settings, and unlocking removal requires either your Emergency Override Passcode or waiting out the Critical-Tier Cooldown.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: "doc.text.magnifyingglass")
                            .font(.title3)
                            .foregroundStyle(.indigo)
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Offline Encrypted Recovery Card")
                                .font(.subheadline.weight(.semibold))
                            Text("A portable passphrase-locked backup file holding your macOS profile removal passwords. Save one (to iCloud Drive or USB) after revealing passwords so even if your Mac is reset or CoreGuard is uninstalled while a profile stays in System Settings, you can unlock and remove that profile here.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Decrypt Saved Recovery Card...") {
                            openRecoveryCardPicker()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(.vertical, 4)
                }
            }
            .padding()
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
