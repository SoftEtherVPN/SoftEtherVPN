// swift-tools-version: 5.9
import PackageDescription
import Foundation

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let repoRoot = URL(fileURLWithPath: packageDir).deletingLastPathComponent().path

let coreBuildCandidates = [
    ProcessInfo.processInfo.environment["SE_MACOS_BUILD_DIR"],
    "\(repoRoot)/build/macos",
    "\(packageDir)/build-macos"
].compactMap { $0 }

let coreBuildDir = coreBuildCandidates.first {
    FileManager.default.fileExists(atPath: "\($0)/libse_macos.a")
} ?? "\(repoRoot)/build/macos"

let libSearchCandidates = [
    coreBuildDir,
    "\(coreBuildDir)/softether-core",
    "/opt/homebrew/opt/openssl@3/lib",
    "/usr/local/opt/openssl@3/lib",
    "/opt/local/libexec/openssl3/lib",
    "/opt/homebrew/lib",
    "/usr/local/lib",
    "/opt/local/lib",
    "/opt/homebrew/opt/readline/lib",
    "/usr/local/opt/readline/lib"
].filter { FileManager.default.fileExists(atPath: $0) }

let coreLinkerFlags: [String] = libSearchCandidates.flatMap { ["-L\($0)"] } + [
    "-lse_macos",
    "-lse_macos_helper_lib",
    "-lcedar",
    "-lmayaqua",
    "-lhamcore"
]

let coreLinkerSettings: [LinkerSetting] = [
    .unsafeFlags(coreLinkerFlags),
    .linkedLibrary("ssl"),
    .linkedLibrary("crypto"),
    .linkedLibrary("sodium"),
    .linkedLibrary("z"),
    .linkedLibrary("iconv"),
    .linkedLibrary("pcap"),
    .linkedLibrary("readline"),
    .linkedLibrary("ncurses"),
    .linkedFramework("CoreFoundation"),
    .linkedFramework("SystemConfiguration"),
    .linkedFramework("Security"),
    .linkedFramework("Network")
]

let package = Package(
    name: "SoftEtherKit",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(
            name: "SoftEtherKit",
            targets: ["SoftEtherKit"]
        ),
        .executable(
            name: "SoftEtherMacApp",
            targets: ["SoftEtherMacApp"]
        )
    ],
    targets: [
        .systemLibrary(
            name: "SoftEtherCore",
            path: "include"
        ),
        .target(
            name: "SoftEtherKit",
            dependencies: ["SoftEtherCore"],
            path: "Sources/SoftEtherKit",
            linkerSettings: coreLinkerSettings
        ),
        .executableTarget(
            name: "SoftEtherMacApp",
            dependencies: ["SoftEtherKit"],
            path: "Sources/SoftEtherMacApp"
        ),
        .testTarget(
            name: "SoftEtherKitTests",
            dependencies: ["SoftEtherKit"],
            path: "Tests/SoftEtherKitTests"
        )
    ]
)
