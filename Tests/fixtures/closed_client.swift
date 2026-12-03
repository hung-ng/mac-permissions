import Foundation
import Darwin

@main
struct ClosedClientProbe {
    static func main() throws {
        let client = PinnedClient(profile: try ConnectionProfile(path: CommandLine.arguments[1]))
        let finished = DispatchSemaphore(value: 0)
        client.call("GET", "/v1/status") { status in
            guard case .success = status else { exit(1) }
            client.close()
            client.close()
            client.call("GET", "/v1/requests") { result in
                guard case .failure(let error) = result else { exit(1) }
                print(error)
                finished.signal()
            }
        }
        if finished.wait(timeout: .now() + 15) == .timedOut { exit(1) }
    }
}
