// Clean macOS VM for the acceptance of Etappe 7 (no Xcode, no device registration).
//   vm-tool install <folder>               downloads macOS from Apple and installs it
//   vm-tool run <folder> [--provision]     opens the VM in a window; --provision on the first start
//                                          creates the account from FACTORVPN_VM_USER/_PASSWORD
// Build and sign with Release/vm/vm.sh (needs com.apple.security.virtualization).
import AppKit
import Virtualization

setvbuf(stdout, nil, _IOLBF, 0)

struct Files {
    let folder: URL
    var disk: URL { folder.appending(path: "Disk.img") }
    var auxiliary: URL { folder.appending(path: "AuxiliaryStorage") }
    var hardwareModel: URL { folder.appending(path: "HardwareModel") }
    var machineIdentifier: URL { folder.appending(path: "MachineIdentifier") }
    var restoreImage: URL { folder.appending(path: "Restore.ipsw") }
}

func fail(_ text: String) -> Never {
    FileHandle.standardError.write(Data("FEHLER: \(text)\n".utf8))
    exit(1)
}

/// Fixed, so that vm.sh finds the guest's address in the DHCP leases.
let macAddress = "d6:a7:58:8e:78:07"

@MainActor
func configuration(_ files: Files, platform: VZMacPlatformConfiguration) throws -> VZVirtualMachineConfiguration {
    let configuration = VZVirtualMachineConfiguration()
    configuration.platform = platform
    configuration.bootLoader = VZMacOSBootLoader()
    configuration.cpuCount = 6
    configuration.memorySize = 8 << 30
    let graphics = VZMacGraphicsDeviceConfiguration()
    graphics.displays = [VZMacGraphicsDisplayConfiguration(widthInPixels: 1440, heightInPixels: 900, pixelsPerInch: 80)]
    configuration.graphicsDevices = [graphics]
    configuration.storageDevices = [VZVirtioBlockDeviceConfiguration(
        attachment: try VZDiskImageStorageDeviceAttachment(url: files.disk, readOnly: false))]
    let network = VZVirtioNetworkDeviceConfiguration()
    network.macAddress = VZMACAddress(string: macAddress)!
    network.attachment = VZNATNetworkDeviceAttachment()
    configuration.networkDevices = [network]
    configuration.pointingDevices = [VZMacTrackpadConfiguration(), VZUSBScreenCoordinatePointingDeviceConfiguration()]
    configuration.keyboards = [VZMacKeyboardConfiguration()]
    configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    try configuration.validate()
    return configuration
}

@MainActor
func install(_ files: Files) async throws {
    guard !FileManager.default.fileExists(atPath: files.disk.path) else { fail("\(files.disk.path) existiert schon") }
    var folder = files.folder
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try folder.setResourceValues(values)

    if !FileManager.default.fileExists(atPath: files.restoreImage.path) {
        let latest = try await VZMacOSRestoreImage.latestSupported
        let version = latest.operatingSystemVersion
        print("Lade macOS \(version.majorVersion).\(version.minorVersion).\(version.patchVersion) (\(latest.buildVersion)) von \(latest.url.host() ?? "?")")
        let partial = files.folder.appending(path: "Restore.partial")
        let curl = Process()
        curl.executableURL = URL(filePath: "/usr/bin/curl")
        curl.arguments = ["-fL", "--proto", "=https", "--retry", "5", "-C", "-", "-sS", "-o", partial.path, latest.url.absoluteString]
        try curl.run()
        await withCheckedContinuation { continuation in
            DispatchQueue.global().async { curl.waitUntilExit(); continuation.resume() }
        }
        guard curl.terminationStatus == 0 else { fail("Download fehlgeschlagen (\(curl.terminationStatus))") }
        try FileManager.default.moveItem(at: partial, to: files.restoreImage)
    }

    let image = try await VZMacOSRestoreImage.image(from: files.restoreImage)
    guard let requirements = image.mostFeaturefulSupportedConfiguration else { fail("Dieser Mac unterstützt das Image nicht") }
    let platform = VZMacPlatformConfiguration()
    platform.hardwareModel = requirements.hardwareModel
    platform.auxiliaryStorage = try VZMacAuxiliaryStorage(creatingStorageAt: files.auxiliary, hardwareModel: requirements.hardwareModel)
    try requirements.hardwareModel.dataRepresentation.write(to: files.hardwareModel)
    try platform.machineIdentifier.dataRepresentation.write(to: files.machineIdentifier)
    FileManager.default.createFile(atPath: files.disk.path, contents: nil)
    let disk = try FileHandle(forWritingTo: files.disk)
    try disk.truncate(atOffset: 80 << 30) // sparse
    try disk.close()

    let machine = VZVirtualMachine(configuration: try configuration(files, platform: platform))
    let installer = VZMacOSInstaller(virtualMachine: machine, restoringFromImageAt: files.restoreImage)
    let progress = installer.progress
    let reporter = Task { @MainActor in
        while !Task.isCancelled {
            print("Installation \(Int(progress.fractionCompleted * 100)) %")
            try? await Task.sleep(for: .seconds(20))
        }
    }
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
        installer.install { continuation.resume(with: $0) }
    }
    reporter.cancel()
    print("Installiert")
}

@MainActor
final class Runner: NSObject, NSApplicationDelegate, @preconcurrency VZVirtualMachineDelegate {
    let files: Files
    let provision: Bool
    var machine: VZVirtualMachine?
    var window: NSWindow?
    var signals: [any DispatchSourceSignal] = []

    init(files: Files, provision: Bool) {
        self.files = files
        self.provision = provision
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        do { try start() } catch { fail(error.localizedDescription) }
    }

    func start() throws {
        let platform = VZMacPlatformConfiguration()
        guard let model = VZMacHardwareModel(dataRepresentation: try Data(contentsOf: files.hardwareModel)),
              let identifier = VZMacMachineIdentifier(dataRepresentation: try Data(contentsOf: files.machineIdentifier)) else {
            fail("VM-Dateien unvollständig")
        }
        platform.hardwareModel = model
        platform.machineIdentifier = identifier
        platform.auxiliaryStorage = VZMacAuxiliaryStorage(contentsOf: files.auxiliary)
        let machine = VZVirtualMachine(configuration: try configuration(files, platform: platform))
        machine.delegate = self
        self.machine = machine

        let view = VZVirtualMachineView(frame: NSRect(x: 0, y: 0, width: 1440, height: 900))
        view.virtualMachine = machine
        view.capturesSystemKeys = true
        let window = NSWindow(contentRect: view.frame, styleMask: [.titled, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "FactorVPN-Test-VM"
        window.contentView = view
        window.center()
        window.makeKeyAndOrderFront(nil)
        window.makeFirstResponder(view)
        self.window = window

        for number in [SIGTERM, SIGINT] {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
            source.setEventHandler { MainActor.assumeIsolated { try? self.machine?.requestStop() } }
            source.resume()
            signals.append(source)
        }

        signal(SIGUSR1, SIG_IGN)
        let typing = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: .main)
        typing.setEventHandler { MainActor.assumeIsolated { self.runCommands(in: view) } }
        typing.resume()
        signals.append(typing)

        let options = VZMacOSVirtualMachineStartOptions()
        if provision {
            let environment = ProcessInfo.processInfo.environment
            guard let user = environment["FACTORVPN_VM_USER"], let password = environment["FACTORVPN_VM_PASSWORD"] else {
                fail("FACTORVPN_VM_USER und FACTORVPN_VM_PASSWORD fehlen")
            }
            let guest = VZMacGuestProvisioningOptions()
            guest.fullName = user
            guest.username = user
            guest.password = password
            guest.logsInAutomatically = true
            guest.enablesRemoteLogin = true
            try options.setGuestProvisioning(guest)
        }
        machine.start(options: options) { error in
            if let error { fail(error.localizedDescription) }
            print("VM läuft")
        }
    }

    /// Commands from `vm.sh do`, one per line: click X Y [count], drag X Y X Y, type TEXT,
    /// key NAME, wait SECONDS. Coordinates are points of the VM window as in its screenshots, title bar included.
    func runCommands(in view: VZVirtualMachineView) {
        let file = files.folder.appending(path: "commands.txt")
        guard let text = try? String(contentsOf: file, encoding: .utf8) else { return }
        try? FileManager.default.removeItem(at: file)
        Task { @MainActor in
            for line in text.split(separator: "\n") {
                let words = line.split(separator: " ").map(String.init)
                let numbers = words.dropFirst().compactMap(Double.init)
                switch words.first {
                case "click" where numbers.count >= 2:
                    let point = NSPoint(x: numbers[0], y: numbers[1])
                    await mouse(.mouseMoved, point, view)
                    for click in 1...Int(numbers.count > 2 ? numbers[2] : 1) {
                        await mouse(.leftMouseDown, point, view, clicks: click)
                        await mouse(.leftMouseUp, point, view, clicks: click)
                    }
                case "drag" where numbers.count == 4:
                    let start = NSPoint(x: numbers[0], y: numbers[1])
                    await mouse(.mouseMoved, start, view)
                    await mouse(.leftMouseDown, start, view)
                    for step in 1...20 {
                        let part = Double(step) / 20
                        await mouse(.leftMouseDragged, NSPoint(x: start.x + (numbers[2] - start.x) * part, y: start.y + (numbers[3] - start.y) * part), view)
                    }
                    await mouse(.leftMouseUp, NSPoint(x: numbers[2], y: numbers[3]), view)
                case "type": await type(String(line.dropFirst(5)).replacingOccurrences(of: "\\t", with: "\t"), view)
                case "key" where words.count == 2: if let code = Self.namedKeys[words[1]] { await press(code, "", [], view) }
                case "wait" where numbers.count == 1: try? await Task.sleep(for: .seconds(numbers[0]))
                default: print("Unbekannt: \(line)")
                }
                try? await Task.sleep(for: .milliseconds(150))
            }
            print("Befehle ausgeführt")
        }
    }

    private static let namedKeys: [String: UInt16] = ["return": 36, "tab": 48, "space": 49, "escape": 53, "down": 125, "up": 126]
    /// Key codes of the US layout the guest uses.
    private static let keyCodes: [Character: UInt16] = [
        "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9, "b": 11, "q": 12, "w": 13, "e": 14, "r": 15,
        "y": 16, "t": 17, "1": 18, "2": 19, "3": 20, "4": 21, "6": 22, "5": 23, "9": 25, "7": 26, "-": 27, "8": 28, "0": 29, "o": 31,
        "u": 32, "i": 34, "p": 35, "l": 37, "j": 38, "k": 40, "n": 45, "m": 46, ".": 47, "/": 44, " ": 49, "\t": 48,
    ]

    private func type(_ text: String, _ view: VZVirtualMachineView) async {
        for character in text {
            guard let code = Self.keyCodes[Character(character.lowercased())] else { continue }
            await press(code, String(character), character.isUppercase ? .shift : [], view)
        }
    }

    private func press(_ code: UInt16, _ characters: String, _ flags: NSEvent.ModifierFlags, _ view: VZVirtualMachineView) async {
        for type in [NSEvent.EventType.keyDown, .keyUp] {
            let event = NSEvent.keyEvent(with: type, location: .zero, modifierFlags: flags, timestamp: ProcessInfo.processInfo.systemUptime,
                                         windowNumber: view.window?.windowNumber ?? 0, context: nil, characters: characters,
                                         charactersIgnoringModifiers: characters.lowercased(), isARepeat: false, keyCode: code)
            if let event { if type == .keyDown { view.keyDown(with: event) } else { view.keyUp(with: event) } }
            try? await Task.sleep(for: .milliseconds(25))
        }
    }

    private func mouse(_ type: NSEvent.EventType, _ point: NSPoint, _ view: VZVirtualMachineView, clicks: Int = 1) async {
        guard let window = view.window else { return }
        // Screenshots of the window are scaled to a width of 1372 points and start at the top left.
        let scale = window.frame.width / 1372
        let location = NSPoint(x: point.x * scale, y: window.frame.height - point.y * scale)
        guard let event = NSEvent.mouseEvent(with: type, location: location, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                                             windowNumber: window.windowNumber, context: nil, eventNumber: 0, clickCount: clicks,
                                             pressure: type == .leftMouseDown || type == .leftMouseDragged ? 1 : 0) else { return }
        switch type {
        case .leftMouseDown: view.mouseDown(with: event)
        case .leftMouseUp: view.mouseUp(with: event)
        case .leftMouseDragged: view.mouseDragged(with: event)
        default: view.mouseMoved(with: event)
        }
        try? await Task.sleep(for: .milliseconds(40))
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        print("VM ausgeschaltet")
        exit(0)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: any Error) {
        fail(error.localizedDescription)
    }
}

let arguments = CommandLine.arguments
guard arguments.count >= 3 else { fail("Aufruf: vm-tool install|run <Ordner> [--provision]") }
let files = Files(folder: URL(filePath: arguments[2]).absoluteURL)
switch arguments[1] {
case "install":
    Task { @MainActor in
        do { try await install(files); exit(0) } catch { fail(String(describing: error)) }
    }
    RunLoop.main.run()
case "run":
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    let runner = Runner(files: files, provision: arguments.contains("--provision"))
    app.delegate = runner
    app.run()
default:
    fail("Unbekannter Befehl \(arguments[1])")
}
