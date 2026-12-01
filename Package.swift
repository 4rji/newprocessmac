// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "NewProcess",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(name: "NewProcess", path: "Sources/NewProcess")
    ]
)
