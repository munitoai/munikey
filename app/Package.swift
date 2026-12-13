// swift-tools-version: 6.2
// The macOS app of Munikey. It has no dependency outside the SDK, so nothing reaches the build from a registry.
import PackageDescription

let package = Package(
    name: "Munikey",
    defaultLocalization: "en",
    // Liquid Glass came with macOS 26, and Munikey uses it directly.
    platforms: [.macOS(.v26)],
    products: [
        .executable(name: "Munikey", targets: ["Munikey"]),
        .library(name: "MunikeyKit", targets: ["MunikeyKit"]),
    ],
    targets: [
        .target(name: "MunikeyKit"),
        .executableTarget(name: "Munikey", dependencies: ["MunikeyKit"]),
        .testTarget(
            name: "MunikeyKitTests",
            dependencies: ["MunikeyKit"],
            // With only the Command Line Tools, SwiftPM does not pass the folder of the Swift Testing macros. Xcode
            // finds them without help, and a folder that does not exist does no harm there.
            swiftSettings: [.unsafeFlags(["-plugin-path", "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing"])]
        ),
    ]
)
