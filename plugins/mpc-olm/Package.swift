// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MpcOlm",
    platforms: [.iOS(.v16)],
    products: [
        .library(
            name: "MpcOlm",
            targets: ["MpcOlmPlugin"]
        )
    ],
    dependencies: [
        .package(name: "capacitor-ios", path: "../../ios/App/CapApp-SPM/symlinks/capacitor-ios")
    ],
    targets: [
        .binaryTarget(
            name: "mpc_olmFFI",
            path: "MpcOlmFFI.xcframework"
        ),
        .target(
            name: "MpcOlmPlugin",
            dependencies: [
                .product(name: "Capacitor", package: "capacitor-ios"),
                "mpc_olmFFI"
            ],
            path: "ios/Sources/MpcOlmPlugin",
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("SystemConfiguration"),
                .linkedLibrary("c++"),
                .linkedLibrary("resolv"),
                .linkedLibrary("z")
            ]
        )
    ]
)
