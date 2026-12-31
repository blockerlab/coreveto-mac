// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "CoreGuard",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "CorePolicy",
            targets: ["CorePolicy"]
        ),
        .executable(
            name: "coreguardd",
            targets: ["coreguardd"]
        ),
        .executable(
            name: "coreguard-native-host",
            targets: ["coreguard-native-host"]
        ),
        .executable(
            name: "CoreGuardApp",
            targets: ["CoreGuardApp"]
        ),
    ],
    targets: [
        .target(
            name: "CorePolicy"
        ),
        .executableTarget(
            name: "coreguardd",
            dependencies: ["CorePolicy"]
        ),
        .executableTarget(
            name: "coreguard-native-host",
            dependencies: ["CorePolicy"]
        ),
        .executableTarget(
            name: "CoreGuardApp",
            dependencies: ["CorePolicy"]
        ),
        .testTarget(
            name: "CorePolicyTests",
            dependencies: ["CorePolicy"]
        ),
        .testTarget(
            name: "CoreGuardAppTests",
            dependencies: ["CorePolicy", "CoreGuardApp", "coreguardd"]
        ),
        .testTarget(
            name: "CoreGuardDaemonTests",
            dependencies: ["CorePolicy", "coreguardd"]
        ),
        .plugin(
            name: "PackageAppPlugin",
            capability: .command(
                intent: .custom(
                    verb: "package-app",
                    description: "Bundle CoreGuardApp.app with embedded coreguardd daemon"
                ),
                permissions: [
                    .writeToPackageDirectory(reason: "Writes dist/CoreGuardApp.app bundle"),
                ]
            )
        ),
    ]
)
