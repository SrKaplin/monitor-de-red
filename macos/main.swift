// Monitor de Red — contenedor nativo para macOS.
// Arranca el motor de mediciones (app/server.py), muestra la interfaz en una ventana propia,
// pone un aviso en el ícono del Dock y manda notificaciones cuando la red falla.
// Cerrar la ventana NO detiene las mediciones (sigue en el Dock); Cmd+Q sí.
// Compilar con construir-app.command (requiere Xcode Command Line Tools).

import Cocoa
import WebKit
import UserNotifications

let PORT = 8790
let BASE = URL(string: "http://127.0.0.1:\(PORT)/")!
let LOG_URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/MonitorDeRed.log")

// MARK: - Rutas

func findAppDir() -> URL? {
    let fm = FileManager.default
    var candidates: [URL] = []
    candidates.append(Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("app"))
    if let p = Bundle.main.object(forInfoDictionaryKey: "MonitorAppDir") as? String {
        candidates.append(URL(fileURLWithPath: p))
    }
    return candidates.first { fm.fileExists(atPath: $0.appendingPathComponent("server.py").path) }
}

func findPython() -> String? {
    let paths = ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"]
    return paths.first { FileManager.default.isExecutableFile(atPath: $0) }
}

// MARK: - Servidor

final class Server {
    private var process: Process?
    private var logHandle: FileHandle?

    func isUp(_ done: @escaping (Bool) -> Void) {
        var req = URLRequest(url: BASE.appendingPathComponent("api/config"))
        req.timeoutInterval = 0.8
        URLSession.shared.dataTask(with: req) { _, resp, _ in
            done((resp as? HTTPURLResponse)?.statusCode == 200)
        }.resume()
    }

    func start() throws {
        guard let dir = findAppDir() else {
            throw NSError(domain: "Monitor", code: 1, userInfo: [NSLocalizedDescriptionKey:
                "No encontré la carpeta “app” junto a Monitor de Red.app."])
        }
        guard let py = findPython() else {
            throw NSError(domain: "Monitor", code: 2, userInfo: [NSLocalizedDescriptionKey:
                "No encontré Python 3. Instálalo con: xcode-select --install"])
        }
        FileManager.default.createFile(atPath: LOG_URL.path, contents: nil)
        logHandle = try? FileHandle(forWritingTo: LOG_URL)
        logHandle?.seekToEndOfFile()

        let p = Process()
        p.executableURL = URL(fileURLWithPath: py)
        p.arguments = [dir.appendingPathComponent("server.py").path, "--no-browser"]
        p.currentDirectoryURL = dir
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
        env["MONITOR_PORT"] = String(PORT)
        env["PYTHONUNBUFFERED"] = "1"
        p.environment = env
        if let h = logHandle { p.standardOutput = h; p.standardError = h }
        try p.run()
        process = p
    }

    func stop() {
        guard let p = process, p.isRunning else { return }
        p.terminate()
        p.waitUntilExit()
    }
}

// MARK: - Vista web que deja arrastrar la ventana desde la barra superior

/// La interfaz avisa (mensaje "zonas") qué tan alta es su barra superior y dónde están los botones.
/// Un clic en la barra que no cae en un botón mueve la ventana; doble clic la maximiza.
final class VistaWeb: WKWebView {
    var altoBarra: CGFloat = 72
    var zonas: [CGRect] = []

    override func mouseDown(with event: NSEvent) {
        let p = convert(event.locationInWindow, from: nil)
        let y = isFlipped ? p.y : bounds.height - p.y
        let punto = CGPoint(x: p.x, y: y)
        if y >= 0 && y < altoBarra && !zonas.contains(where: { $0.insetBy(dx: -2, dy: -2).contains(punto) }) {
            if event.clickCount == 2 {
                window?.performZoom(nil)
            } else {
                window?.performDrag(with: event)
            }
            return
        }
        super.mouseDown(with: event)
    }
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate, WKUIDelegate, WKNavigationDelegate,
                         WKDownloadDelegate, WKScriptMessageHandler, NSWindowDelegate {
    var window: NSWindow!
    var web: VistaWeb!
    let server = Server()
    var startedHere = false
    var ultimoNivel = -1
    var ultimoAviso: Date = .distantPast

    func applicationDidFinishLaunching(_ note: Notification) {
        NSApp.appearance = NSAppearance(named: .darkAqua)
        buildMenu()
        buildWindow()
        showLoading()
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }

        server.isUp { up in
            DispatchQueue.main.async {
                if up { self.loadUI(); return }
                do {
                    try self.server.start()
                    self.startedHere = true
                    self.waitForServer(tries: 0)
                } catch {
                    self.fatal(error.localizedDescription)
                }
            }
        }
    }

    func waitForServer(tries: Int) {
        server.isUp { up in
            DispatchQueue.main.async {
                if up { self.loadUI() }
                else if tries > 80 { self.fatal("El motor de mediciones no arrancó. Revisa ~/Library/Logs/MonitorDeRed.log") }
                else { DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { self.waitForServer(tries: tries + 1) } }
            }
        }
    }

    func loadUI() { web.load(URLRequest(url: BASE)) }

    func buildWindow() {
        let cfg = WKWebViewConfiguration()
        cfg.userContentController.add(self, name: "monitor")
        web = VistaWeb(frame: .zero, configuration: cfg)
        web.uiDelegate = self
        web.navigationDelegate = self
        web.setValue(false, forKey: "drawsBackground")

        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1380, height: 920),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                          backing: .buffered, defer: false)
        window.title = "Monitor de Red"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.minSize = NSSize(width: 980, height: 640)
        window.backgroundColor = NSColor(red: 0.043, green: 0.051, blue: 0.071, alpha: 1)
        window.contentView = web
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.setFrameAutosaveName("MonitorDeRedMain")
        if !window.setFrameUsingName("MonitorDeRedMain") { window.center() }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func showLoading() {
        web.loadHTMLString("""
        <html><body style="margin:0;height:100vh;display:grid;place-items:center;background:#0b0d12;
        color:#a3adc2;font:13px -apple-system,sans-serif">Arrancando el monitor…</body></html>
        """, baseURL: nil)
    }

    func fatal(_ msg: String) {
        let a = NSAlert()
        a.messageText = "No se pudo abrir Monitor de Red"
        a.informativeText = msg
        a.alertStyle = .critical
        a.runModal()
        NSApp.terminate(nil)
    }

    // Cerrar la ventana no detiene las mediciones
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { mostrarVentana() }
        return true
    }

    @objc func mostrarVentana() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationWillTerminate(_ note: Notification) {
        if startedHere { server.stop() }
    }

    // MARK: Aviso en el Dock y notificaciones (mensajes desde la interfaz)
    func userContentController(_ uc: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let d = message.body as? [String: Any] else { return }
        if (d["tipo"] as? String) == "aviso" {
            notificar((d["titulo"] as? String) ?? "Monitor de Red", (d["texto"] as? String) ?? "")
            return
        }
        if (d["tipo"] as? String) == "zonas" {
            web.altoBarra = CGFloat((d["alto"] as? Double) ?? 72)
            web.zonas = ((d["rects"] as? [[Double]]) ?? []).compactMap { r in
                r.count == 4 ? CGRect(x: r[0], y: r[1], width: r[2], height: r[3]) : nil
            }
            return
        }
        let nivel = (d["nivel"] as? Int) ?? -1
        let titulo = (d["titulo"] as? String) ?? ""
        let tile = NSApp.dockTile
        switch nivel {
        case 4: tile.badgeLabel = "✕"
        case 3: tile.badgeLabel = "!"
        case 2: tile.badgeLabel = "•"
        default: tile.badgeLabel = nil
        }
        if nivel >= 3 && ultimoNivel < 3 && ultimoNivel >= 0 && Date().timeIntervalSince(ultimoAviso) > 120 {
            notificar("La red está fallando", titulo)
            ultimoAviso = Date()
        } else if nivel >= 0 && nivel <= 1 && ultimoNivel >= 3 {
            notificar("La conexión se recuperó", titulo)
        }
        if nivel >= 0 { ultimoNivel = nivel }
    }

    func notificar(_ titulo: String, _ cuerpo: String) {
        if NSApp.isActive && window.isVisible { return }   // ya lo está viendo
        let c = UNMutableNotificationContent()
        c.title = titulo
        c.body = cuerpo
        c.sound = .default
        let r = UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil)
        UNUserNotificationCenter.current().add(r, withCompletionHandler: nil)
    }

    // MARK: Menú
    func buildMenu() {
        let main = NSMenu()

        let appItem = NSMenuItem(); main.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "Acerca de Monitor de Red", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Ocultar Monitor de Red", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(withTitle: "Salir (deja de medir)", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        let editItem = NSMenuItem(); main.addItem(editItem)
        let edit = NSMenu(title: "Edición")
        edit.addItem(withTitle: "Deshacer", action: Selector(("undo:")), keyEquivalent: "z")
        let redo = edit.addItem(withTitle: "Rehacer", action: Selector(("redo:")), keyEquivalent: "z")
        redo.keyEquivalentModifierMask = [.command, .shift]
        edit.addItem(.separator())
        edit.addItem(withTitle: "Cortar", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copiar", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Pegar", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Seleccionar todo", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit

        let viewItem = NSMenuItem(); main.addItem(viewItem)
        let view = NSMenu(title: "Visualización")
        view.addItem(withTitle: "Recargar", action: #selector(reload), keyEquivalent: "r")
        let full = view.addItem(withTitle: "Pantalla completa", action: #selector(NSWindow.toggleFullScreen(_:)), keyEquivalent: "f")
        full.keyEquivalentModifierMask = [.command, .control]
        view.addItem(withTitle: "Ver registro del motor", action: #selector(openLog), keyEquivalent: "")
        viewItem.submenu = view

        let winItem = NSMenuItem(); main.addItem(winItem)
        let win = NSMenu(title: "Ventana")
        win.addItem(withTitle: "Mostrar monitor", action: #selector(mostrarVentana), keyEquivalent: "0")
        win.addItem(withTitle: "Cerrar ventana (sigue midiendo)", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        win.addItem(withTitle: "Minimizar", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        win.addItem(withTitle: "Zoom", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        winItem.submenu = win
        NSApp.windowsMenu = win

        NSApp.mainMenu = main
    }

    func applicationDockMenu(_ sender: NSApplication) -> NSMenu? {
        let m = NSMenu()
        m.addItem(withTitle: "Mostrar monitor", action: #selector(mostrarVentana), keyEquivalent: "")
        return m
    }

    @objc func reload() { web.reload() }
    @objc func openLog() { NSWorkspace.shared.open(LOG_URL) }

    // MARK: alert / confirm / prompt
    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let a = NSAlert(); a.messageText = message; a.addButton(withTitle: "OK")
        a.beginSheetModal(for: window) { _ in completionHandler() }
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let a = NSAlert(); a.messageText = message
        a.addButton(withTitle: "Aceptar"); a.addButton(withTitle: "Cancelar")
        a.beginSheetModal(for: window) { r in completionHandler(r == .alertFirstButtonReturn) }
    }

    // MARK: Navegación y descargas (reporte .txt)
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if action.shouldPerformDownload { decisionHandler(.download); return }
        if let u = action.request.url, let h = u.host, h != "127.0.0.1", u.scheme?.hasPrefix("http") == true {
            NSWorkspace.shared.open(u)
            decisionHandler(.cancel); return
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse,
                 decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        if let r = response.response as? HTTPURLResponse,
           (r.value(forHTTPHeaderField: "Content-Disposition") ?? "").contains("attachment") {
            decisionHandler(.download); return
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
        download.delegate = self
    }

    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
        download.delegate = self
    }

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse,
                  suggestedFilename: String, completionHandler: @escaping (URL?) -> Void) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedFilename
        panel.beginSheetModal(for: window) { r in
            guard r == .OK, let url = panel.url else { completionHandler(nil); return }
            try? FileManager.default.removeItem(at: url)
            completionHandler(url)
        }
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { webView.reload() }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
