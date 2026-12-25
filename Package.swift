// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "CometBelt",
    platforms: [.macOS(.v15)],
    targets: [
        .executableTarget(name: "CometBelt", swiftSettings: [.defaultIsolation(MainActor.self)]),
        .testTarget(name: "CometBeltTests", dependencies: ["CometBelt"], swiftSettings: [.defaultIsolation(MainActor.self)])
    ]
)
