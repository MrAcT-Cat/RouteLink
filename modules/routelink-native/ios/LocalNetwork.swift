import ExpoModulesCore
import Foundation
import Network

/// iOS asks for the local network permission the first time an app browses Bonjour or talks to a device
/// on the LAN. RouteLink's requests are plain URLSession calls and iOS never asked (the app was not even
/// listed under Settings → Privacy & Security → Local Network), so the add-router screen calls this:
/// browsing `_http._tcp` makes iOS show the prompt, and the browse is cancelled as soon as it is answered.
///
/// Fork patch (MrAcT-Cat/RouteLink): added for local builds, not part of upstream.
final class LocalNetworkPermission: @unchecked Sendable {
  private let queue = DispatchQueue(label: "io.github.tsix2019.routelink.localnetwork")
  private let lock = NSLock()
  private var browser: NWBrowser?

  /// Starts the browse and waits for iOS to answer: `.ready` once allowed, `.failed` when refused, or
  /// "timeout" when the prompt was not answered within `timeoutMs`. Never throws.
  func request(timeoutMs: Double) async -> [String: Any] {
    let timeout = max(0.5, timeoutMs / 1000)
    let state = await browse(timeout: timeout)
    return ["state": state]
  }

  private func browse(timeout: TimeInterval) async -> String {
    let descriptor = NWBrowser.Descriptor.bonjour(type: "_http._tcp", domain: "local.")
    let browser = NWBrowser(for: descriptor, using: NWParameters())
    lock.lock()
    self.browser = browser
    lock.unlock()

    return await withCheckedContinuation { (continuation: CheckedContinuation<String, Never>) in
      let once = ResumeOnce(continuation)
      browser.stateUpdateHandler = { [weak self] state in
        switch state {
        case .ready:
          once.finish("ready")
          self?.stop()
        case .failed(let error):
          once.finish("failed: \(error.localizedDescription)")
          self?.stop()
        default:
          // .waiting while the prompt is on screen (or without permission): keep browsing until it is answered.
          break
        }
      }
      browser.start(queue: self.queue)
      self.queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
        once.finish("timeout")
        self?.stop()
      }
    }
  }

  private func stop() {
    lock.lock()
    let browser = self.browser
    self.browser = nil
    lock.unlock()
    browser?.stateUpdateHandler = nil
    browser?.cancel()
  }
}

/// Resumes a continuation exactly once, whichever callback (state change, timeout) gets there first.
private final class ResumeOnce: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<String, Never>?

  init(_ continuation: CheckedContinuation<String, Never>) {
    self.continuation = continuation
  }

  func finish(_ value: String) {
    lock.lock()
    let pending = continuation
    continuation = nil
    lock.unlock()
    pending?.resume(returning: value)
  }
}
