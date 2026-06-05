// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "VCWallet",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "wallet", targets: ["wallet"])
    ],
    targets: [
        .executableTarget(name: "wallet")
    ]
)
