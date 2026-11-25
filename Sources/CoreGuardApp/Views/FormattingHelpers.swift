import CorePolicy
import Foundation
import SwiftUI

enum CoreGuardFormatters {
    static func formatCountdown(_ interval: TimeInterval) -> String {
        let total = max(0, Int(ceil(interval)))
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let seconds = total % 60
        if hours > 0 {
            return String(format: "%dh %02dm %02ds", hours, minutes, seconds)
        }
        return String(format: "%dm %02ds", minutes, seconds)
    }

    static func formatDelay(_ seconds: TimeInterval) -> String {
        let totalMinutes = Int(round(seconds / 60))
        let hours = totalMinutes / 60
        let minutes = totalMinutes % 60
        if hours > 0 && minutes > 0 {
            return "\(hours)h \(minutes)m"
        }
        if hours > 0 {
            return "\(hours)h"
        }
        return "\(totalMinutes)m"
    }
}

struct TierBadge: View {
    let tier: DelayTier

    var body: some View {
        Text(tier.displayName)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(tier == .critical ? Color.red.opacity(0.15) : Color.orange.opacity(0.15))
            .foregroundStyle(tier == .critical ? .red : .orange)
            .clipShape(Capsule())
    }
}
