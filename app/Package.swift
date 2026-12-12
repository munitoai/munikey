// swift-tools-version: 6.0
// The macOS app of Munito Broker. It has no dependency outside the SDK, so nothing reaches the build from a registry.
import PackageDescription

let package = Package(
    name: "MunitoBroker",
    defaultLocalization: "en",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "MunitoBroker", targets: ["MunitoBroker"]),
        .library(name: "BrokerKit", targets: ["BrokerKit"]),
    ],
    targets: [
        .target(name: "BrokerKit"),
        .executableTarget(name: "MunitoBroker", dependencies: ["BrokerKit"]),
        .testTarget(
            name: "BrokerKitTests",
            dependencies: ["BrokerKit"],
            // With only the Command Line Tools, SwiftPM does not pass the folder of the Swift Testing macros. Xcode
            // finds them without help, and a folder that does not exist does no harm there.
            swiftSettings: [.unsafeFlags(["-plugin-path", "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing"])]
        ),
    ]
)
