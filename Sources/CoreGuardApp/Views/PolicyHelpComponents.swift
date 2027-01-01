import SwiftUI

/// Structured, plain-language explanation attached to an individual policy control or section.
struct PolicyHelpContent: Identifiable, Hashable, Sendable {
    var id: String { title }
    let title: String
    let summary: String
    let howToUse: String
    let cooldownNote: String?

    init(
        title: String,
        summary: String,
        howToUse: String,
        cooldownNote: String? = nil
    ) {
        self.title = title
        self.summary = summary
        self.howToUse = howToUse
        self.cooldownNote = cooldownNote
    }
}

/// Compact `?` button beside any policy control or section header that opens a native macOS
/// popover explaining what the setting does, how to use it, and what cooldown tier applies.
struct PolicyHelpButton: View {
    let content: PolicyHelpContent
    @State private var isPresented: Bool = false

    var body: some View {
        Button {
            isPresented.toggle()
        } label: {
            Image(systemName: "questionmark.circle")
                .font(.body)
                .foregroundStyle(isPresented ? Color.accentColor : Color.secondary)
        }
        .buttonStyle(.plain)
        .help("Explain \(content.title)")
        .accessibilityLabel("Explain \(content.title)")
        .popover(isPresented: $isPresented, arrowEdge: .trailing) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "info.circle.fill")
                        .foregroundStyle(Color.accentColor)
                    Text(content.title)
                        .font(.headline)
                    Spacer()
                    Button {
                        isPresented = false
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }

                Divider()

                VStack(alignment: .leading, spacing: 4) {
                    Text("What It Does")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(content.summary)
                        .font(.subheadline)
                        .fixedSize(horizontal: false, vertical: true)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("How To Use It")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(content.howToUse)
                        .font(.subheadline)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if let cooldownNote = content.cooldownNote, !cooldownNote.isEmpty {
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: "hourglass")
                            .font(.caption)
                            .foregroundStyle(.orange)
                        Text(cooldownNote)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.orange.opacity(0.08))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(14)
            .frame(width: 360)
        }
    }
}

/// Reusable toggle row pairing a policy switch with its inline `?` explanation button.
struct PolicyToggleRow: View {
    let title: String
    let subtitle: String?
    @Binding var isOn: Bool
    let help: PolicyHelpContent

    init(
        title: String,
        subtitle: String? = nil,
        isOn: Binding<Bool>,
        help: PolicyHelpContent
    ) {
        self.title = title
        self.subtitle = subtitle
        self._isOn = isOn
        self.help = help
    }

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Toggle(title, isOn: $isOn)
                    .tint(.green)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.leading, 20)
                }
            }
            Spacer(minLength: 8)
            PolicyHelpButton(content: help)
        }
    }
}

/// Reusable section title paired with an inline `?` explanation button.
struct PolicySectionHeader: View {
    let title: String
    let systemImage: String?
    let help: PolicyHelpContent

    init(_ title: String, systemImage: String? = nil, help: PolicyHelpContent) {
        self.title = title
        self.systemImage = systemImage
        self.help = help
    }

    var body: some View {
        HStack(spacing: 6) {
            if let systemImage {
                Label(title, systemImage: systemImage)
                    .font(.subheadline.weight(.semibold))
            } else {
                Text(title)
                    .font(.subheadline.weight(.semibold))
            }
            PolicyHelpButton(content: help)
        }
    }
}

/// Full-row clickable disclosure group replacing native macOS `DisclosureGroup`,
/// whose hit target is limited to the tiny disclosure chevron.
struct ClickableDisclosureGroup<Label: View, Content: View>: View {
    private let externalExpanded: Binding<Bool>?
    @State private var localExpanded: Bool = false
    private let content: () -> Content
    private let label: () -> Label

    init(
        isExpanded: Binding<Bool>,
        @ViewBuilder content: @escaping () -> Content,
        @ViewBuilder label: @escaping () -> Label
    ) {
        self.externalExpanded = isExpanded
        self.content = content
        self.label = label
    }

    init(
        initiallyExpanded: Bool = false,
        @ViewBuilder content: @escaping () -> Content,
        @ViewBuilder label: @escaping () -> Label
    ) {
        self.externalExpanded = nil
        self._localExpanded = State(initialValue: initiallyExpanded)
        self.content = content
        self.label = label
    }

    private var isExpandedBinding: Binding<Bool> {
        externalExpanded ?? $localExpanded
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    isExpandedBinding.wrappedValue.toggle()
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .rotationEffect(.degrees(isExpandedBinding.wrappedValue ? 90 : 0))
                        .frame(width: 12, alignment: .center)
                    label()
                    Spacer(minLength: 0)
                }
                .padding(.vertical, 4)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpandedBinding.wrappedValue {
                content()
                    .padding(.top, 6)
            }
        }
    }
}

extension ClickableDisclosureGroup where Label == Text {
    init(
        _ title: String,
        isExpanded: Binding<Bool>,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.init(isExpanded: isExpanded, content: content) {
            Text(title)
                .font(.subheadline.weight(.medium))
        }
    }

    init(
        _ title: String,
        initiallyExpanded: Bool = false,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.init(initiallyExpanded: initiallyExpanded, content: content) {
            Text(title)
                .font(.subheadline.weight(.medium))
        }
    }
}
