import Foundation
import Network
import Security

/// Plain HTTP and pinned HTTPS over Network.framework instead of URLSession (fork patch).
///
/// Two problems on iOS 27 (fork of tsix2019/RouteLink, see the handover notes):
/// - URLSession evaluates the server certificate itself. For a self-signed OpenWrt certificate with only
///   "DNS:OpenWrt" as its subject and no IP address in its SAN, it closed the connection right after the
///   handshake even when the delegate accepted the certificate, so no request was ever sent. Here the
///   TLS verify block accepts the certificate the user pinned by its SHA-256 and refuses every other,
///   whatever its subject, SAN or validity says.
/// - A plain http:// request to the router never left the phone at all. The same request over an
///   NWConnection (the Tailscale address, port 80) is what this engine tries.
/// HTTP/1.1 is spoken by hand: no redirects, no cookies, one request per connection ("Connection: close").
final class RawHttpEngine: @unchecked Sendable {
  private let queue = DispatchQueue(label: "io.github.tsix2019.routelink.raw-http")

  func execute(_ options: HttpRequestOptions) async throws -> [String: Any] {
    guard let url = URL(string: options.url), url.scheme == "http" || url.scheme == "https", let host = url.host else {
      throw nativeError("ERR_INVALID_ARGUMENT", "invalid url: \(options.url)")
    }
    let secure = url.scheme == "https"
    let mode = options.tls?.mode ?? "system"
    let pin = options.tls?.sha256?.lowercased()
    if mode == "pinned" && pin?.count != 64 {
      throw nativeError("ERR_INVALID_ARGUMENT", "pinned mode requires a 64-char sha256")
    }
    // "insecure-probe" (discovery): any certificate, like TaskDelegate does for URLSession.
    let acceptAny = secure && mode == "insecure-probe"
    let port = url.port ?? (secure ? 443 : 80)
    let timeout = max(0.5, options.timeoutMs / 1000)
    let deadline = Date().addingTimeInterval(timeout)

    let connection = makeConnection(host: host, port: port, pin: mode == "pinned" ? pin : nil, acceptAny: acceptAny)
    defer { connection.cancel() }

    // 1. TCP + TLS (the verify block checks the pin), then the request, then the response head.
    try await waitUntilReady(connection, pinned: mode == "pinned", deadline: deadline)
    try await send(requestBytes(options, host: host, port: port), on: connection, deadline: deadline)
    let head = try await readHead(on: connection, deadline: deadline)

    // 2. Status line and headers.
    guard let split = head.range(of: Data("\r\n\r\n".utf8)) else {
      throw nativeError("ERR_NETWORK", "the server closed the connection before the response headers ended")
    }
    let headerText = String(decoding: head[..<split.lowerBound], as: UTF8.self)
    var body = Data(head[split.upperBound...])
    let lines = headerText.components(separatedBy: "\r\n")
    let statusParts = lines.first?.split(separator: " ", maxSplits: 2) ?? []
    guard statusParts.count >= 2, statusParts[0].hasPrefix("HTTP/"), let status = Int(statusParts[1]) else {
      throw nativeError("ERR_NETWORK", "not an HTTP response: \(lines.first ?? "")")
    }
    var headers: [String: [String]] = [:]
    for line in lines.dropFirst() {
      guard let colon = line.firstIndex(of: ":") else { continue }
      let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
      let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
      headers[name, default: []].append(value)
    }

    // 3. Body: chunked, Content-Length, or until the server closes (Connection: close).
    let chunked = (headers["transfer-encoding"]?.last?.lowercased() ?? "").contains("chunked")
    let length = headers["content-length"]?.last.flatMap { Int($0) }
    if chunked {
      body = try await readChunked(first: body, on: connection, deadline: deadline)
    } else if let length {
      while body.count < length {
        let more = try await readMore(on: connection, deadline: deadline)
        if more.isEmpty { break }
        body.append(more)
      }
      if body.count > length { body = body.prefix(length) }
    } else {
      while true {
        let more = try await readMore(on: connection, deadline: deadline)
        if more.isEmpty { break }
        body.append(more)
      }
    }

    return [
      "status": status,
      "headers": headers,
      "body": options.responseEncoding == "base64"
        ? body.base64EncodedString() : String(decoding: body, as: UTF8.self),
    ]
  }

  // MARK: - Connection

  /// TLS with the pin (pinned) or accepting every certificate (insecure-probe); plain TCP for HTTP.
  private func makeConnection(host: String, port: Int, pin: String?, acceptAny: Bool) -> NWConnection {
    let tcp = NWProtocolTCP.Options()
    let params: NWParameters
    if let pin {
      params = NWParameters(tls: tlsOptions(pin: pin), tcp: tcp)
    } else if acceptAny {
      let tls = NWProtocolTLS.Options()
      sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in complete(true) }, queue)
      params = NWParameters(tls: tls, tcp: tcp)
    } else {
      params = NWParameters(tls: nil, tcp: tcp)
    }
    return NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: UInt16(port))!, using: params)
  }

  private func tlsOptions(pin: String) -> NWProtocolTLS.Options {
    let tls = NWProtocolTLS.Options()
    // The verify block: the leaf certificate's SHA-256 equals the pin. Accepts a self-signed certificate
    // with any subject/SAN/expiry — the pin is the whole check (the fingerprint the user saw and trusted).
    sec_protocol_options_set_verify_block(
      tls.securityProtocolOptions,
      { _, trust, complete in
        let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
        let chain = (SecTrustCopyCertificateChain(secTrust) as? [SecCertificate]) ?? []
        guard let leaf = chain.first else {
          complete(false)
          return
        }
        complete(sha256Hex(SecCertificateCopyData(leaf) as Data) == pin)
      },
      DispatchQueue.global(qos: .userInitiated)
    )
    return tls
  }

  private func waitUntilReady(_ connection: NWConnection, pinned: Bool, deadline: Date) async throws {
    let error: NWError? = await withCheckedContinuation { continuation in
      let once = ResumeOnceValue<NWError?>(continuation)
      connection.stateUpdateHandler = { state in
        switch state {
        case .ready:
          once.finish(nil)
        case .failed(let error):
          once.finish(error)
        case .cancelled:
          once.finish(NWError.posix(.ECANCELED))
        default:
          break
        }
      }
      connection.start(queue: queue)
      queue.asyncAfter(deadline: .now() + max(0, deadline.timeIntervalSinceNow)) {
        once.finish(NWError.posix(.ETIMEDOUT))
      }
    }
    guard let error else { return }
    if case .posix(.ETIMEDOUT) = error {
      throw nativeError("ERR_TIMEOUT", "request timed out")
    }
    // A TLS failure here means the verify block refused the certificate (its status is in the text).
    if case .tls(let code) = error {
      if pinned {
        throw nativeError("ERR_TLS_PIN_MISMATCH", "certificate does not match the pinned fingerprint (tls \(code))")
      }
      throw nativeError("ERR_TLS_UNTRUSTED", "tls handshake failed (tls \(code))")
    }
    throw nativeError("ERR_UNREACHABLE", "\(error)")
  }

  // MARK: - I/O

  private func requestBytes(_ options: HttpRequestOptions, host: String, port: Int) throws -> Data {
    let method = options.method.uppercased()
    let target: String
    if let url = URL(string: options.url) {
      let path = url.path.isEmpty ? "/" : url.path
      target = url.query.map { "\(path)?\($0)" } ?? path
    } else {
      target = "/"
    }
    let hostHeader = (port == 443) ? host : "\(host):\(port)"
    var text = "\(method) \(target) HTTP/1.1\r\n"
    text += "Host: \(hostHeader)\r\n"
    text += "Connection: close\r\n"
    text += "Accept: */*\r\n"
    var hasContentType = false
    for (name, value) in options.headers {
      let lower = name.lowercased()
      if lower == "host" || lower == "connection" || lower == "content-length" { continue }
      if lower == "content-type" { hasContentType = true }
      text += "\(name): \(value)\r\n"
    }
    let body = (method == "POST" || method == "PUT" || method == "PATCH") ? (options.body ?? "") : ""
    if !body.isEmpty || method == "POST" {
      let bytes = Data(body.utf8)
      if !hasContentType { text += "Content-Type: application/x-www-form-urlencoded\r\n" }
      text += "Content-Length: \(bytes.count)\r\n"
      text += "\r\n"
      var data = Data(text.utf8)
      data.append(bytes)
      return data
    }
    text += "\r\n"
    return Data(text.utf8)
  }

  private func send(_ data: Data, on connection: NWConnection, deadline: Date) async throws {
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
      connection.send(content: data, completion: .contentProcessed { error in
        if let error { continuation.resume(throwing: nativeError("ERR_NETWORK", "\(error)")) }
        else { continuation.resume() }
      })
    }
  }

  /// Reads until the end of the response headers ("\r\n\r\n") or the connection closes.
  private func readHead(on connection: NWConnection, deadline: Date) async throws -> Data {
    var buffer = Data()
    while buffer.range(of: Data("\r\n\r\n".utf8)) == nil {
      let more = try await readMore(on: connection, deadline: deadline)
      if more.isEmpty { break }
      buffer.append(more)
    }
    return buffer
  }

  /// One receive; empty data means the server closed the connection.
  private func readMore(on connection: NWConnection, deadline: Date) async throws -> Data {
    if deadline.timeIntervalSinceNow <= 0 { throw nativeError("ERR_TIMEOUT", "request timed out") }
    return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
      connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, _, error in
        if let data, !data.isEmpty {
          continuation.resume(returning: data)
        } else if let error {
          continuation.resume(throwing: nativeError("ERR_NETWORK", "\(error)"))
        } else {
          continuation.resume(returning: Data())
        }
      }
    }
  }

  private func readChunked(first: Data, on connection: NWConnection, deadline: Date) async throws -> Data {
    var buffer = first
    var out = Data()
    while true {
      while buffer.range(of: Data("\r\n".utf8)) == nil {
        let more = try await readMore(on: connection, deadline: deadline)
        if more.isEmpty { return out }
        buffer.append(more)
      }
      let lineEnd = buffer.range(of: Data("\r\n".utf8))!
      let line = String(decoding: buffer[..<lineEnd.lowerBound], as: UTF8.self)
      buffer.removeSubrange(..<lineEnd.upperBound)
      let sizeText = line.split(separator: ";").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
      guard let size = Int(sizeText, radix: 16) else {
        throw nativeError("ERR_NETWORK", "bad chunk size: \(line)")
      }
      if size == 0 { return out }
      while buffer.count < size + 2 {
        let more = try await readMore(on: connection, deadline: deadline)
        if more.isEmpty { return out }
        buffer.append(more)
      }
      out.append(buffer.prefix(size))
      buffer.removeFirst(size + 2)
    }
  }
}

/// Resumes a continuation exactly once, whichever callback (state change, timeout) gets there first.
final class ResumeOnceValue<T>: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<T, Never>?

  init(_ continuation: CheckedContinuation<T, Never>) {
    self.continuation = continuation
  }

  func finish(_ value: T) {
    lock.lock()
    let pending = continuation
    continuation = nil
    lock.unlock()
    pending?.resume(returning: value)
  }
}
