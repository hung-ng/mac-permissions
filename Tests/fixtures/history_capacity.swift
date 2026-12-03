import Foundation
import Darwin

private final class FixtureClock {
    private let lock = NSLock()
    private var now: TimeInterval = 1000

    func read() -> TimeInterval {
        lock.lock(); defer { lock.unlock() }
        return now
    }

    func advance(_ interval: TimeInterval) {
        lock.lock(); defer { lock.unlock() }
        now += interval
    }
}

@main
struct HistoryCapacity {
    static func require(_ condition: Bool, _ description: String) throws {
        if !condition { try fail(description) }
    }

    static func reject(_ message: String, _ action: () throws -> Void) throws {
        do {
            try action()
        } catch let error as Failure {
            try require(error.description.contains(message), "Unexpected rejection: \(error)")
            return
        }
        try fail("Expected rejection: " + message)
    }

    static func waitForExit(_ session: Session) throws {
        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline {
            session.lock.lock()
            let ended = session.exitCode != nil
            session.lock.unlock()
            if ended { return }
            Thread.sleep(forTimeInterval: 0.02)
        }
        try fail("The fixture tool did not finish")
    }

    static func main() throws {
        let root = URL(fileURLWithPath: CommandLine.arguments[1])
        let clock = FixtureClock()
        let core = try Core(state: root.appendingPathComponent("retention-state"), port: 43187, clock: clock.read)

        func call(_ method: String, _ path: String, _ body: [String: Any] = [:],
                  query: [String: String] = [:], role: String = "owner") throws -> [String: Any] {
            try core.handle(method: method, path: "/v1" + path, query: query, body: body, role: role)
        }
        func route(_ request: [String: Any]) -> String {
            "/requests/" + (request["id"] as! String)
        }
        func probe(_ path: String) throws -> [String: Any] {
            try call("POST", "/requests", ["operation": "probe", "path": path])
        }
        func report() throws -> [String: Any] {
            try call("POST", "/reports", ["pid": getpid(), "path": root.path, "errno": Int(EPERM)])
        }
        func approve(_ request: [String: Any]) throws {
            _ = try call("POST", route(request) + "/approve", ["fingerprint": request["fingerprint"]!])
        }
        func launch(_ executable: String, _ args: [String]) throws -> [String: Any] {
            let request = try call("POST", "/requests", ["executable": executable, "args": args,
                                                        "cwd": root.path, "env": [String: String]()])
            try approve(request)
            return request
        }
        func requireState(_ request: [String: Any], _ state: String) throws {
            try require(try call("GET", route(request))["state"] as? String == state, "Expected state " + state)
        }
        func requireReclaimed(_ request: [String: Any]) throws {
            try reject("Unknown route or request") { _ = try call("GET", route(request)) }
        }
        func poll(_ launch: [String: Any], after: Int = 0) throws -> [String: Any] {
            try call("GET", route(launch) + "/events", query: ["after": String(after)], role: "launcher")
        }
        func waitForEvents(_ launch: [String: Any], until predicate: ([String: Any]) -> Bool) throws -> [String: Any] {
            let deadline = Date().addingTimeInterval(5)
            var result = try poll(launch)
            while !predicate(result), Date() < deadline {
                Thread.sleep(forTimeInterval: 0.02)
                result = try poll(launch)
            }
            try require(predicate(result), "The fixture did not reach the expected output state")
            return result
        }

        let output = try launch("/usr/bin/printf", ["retained output"])
        let completion = try waitForEvents(output) { $0["complete"] as? Bool == true }
        if let events = completion["events"] as? [[String: Any]], let chunk = events.first?["data"] as? String {
            try require(Data(base64Encoded: chunk) == Data("retained output".utf8), "Unexpected fixture output")
        } else {
            try fail("The fixture did not produce output")
        }

        let oldestReport = try report()
        let expired = try probe(root.path)
        let blocked = try probe(root.appendingPathComponent("missing").path)
        try approve(blocked)
        clock.advance(10)
        let silent = try launch("/usr/bin/true", [])
        try waitForExit(core.sessions[silent["id"] as! String]!)
        clock.advance(10)
        let early = try launch("/bin/sh", ["-c", "printf '%s' 'early output'; read -r line"])
        let earlySession = core.sessions[early["id"] as! String]!
        defer { earlySession.cancel() }
        let earlyOutput = try waitForEvents(early) { ($0["events"] as? [[String: Any]])?.isEmpty == false }
        _ = try poll(early, after: earlyOutput["next"] as! Int)
        try requireState(early, "running")
        try earlySession.writeInput(Data("done\n".utf8), eof: true)
        try waitForExit(earlySession)

        clock.advance(30)
        let finishedProbe = try probe(root.path)
        try approve(finishedProbe)
        clock.advance(601)
        let running = try launch("/bin/sleep", ["30"])
        let runningSession = core.sessions[running["id"] as! String]!
        defer {
            runningSession.cancel()
            try? waitForExit(runningSession)
        }

        let recent = try probe(root.path)
        for _ in core.requests.count..<500 { _ = try probe(root.path) }
        try reject("Unsupported operation") { _ = try call("POST", "/requests", ["operation": "invalid"]) }
        try requireState(oldestReport, "reported")
        _ = try probe(root.path)
        try requireReclaimed(oldestReport)
        _ = try probe(root.path)
        try requireReclaimed(silent)
        _ = try probe(root.path)
        try requireReclaimed(early)
        try requireState(finishedProbe, "succeeded")
        let replacementReport = try report()
        try requireReclaimed(finishedProbe)
        try requireState(expired, "expired")
        try reject("Only pending or blocked requests can be denied") {
            _ = try call("POST", route(expired) + "/deny", ["fingerprint": expired["fingerprint"]!])
        }
        try requireState(blocked, "blocked")
        try requireState(running, "running")
        try requireState(recent, "pending")
        try reject("Request limit reached") { _ = try probe(root.path) }
        let remaining = try poll(output)["events"] as? [[String: Any]]
        try require(remaining?.first?["data"] as? String == Data("retained output".utf8).base64EncodedString(),
                    "Capacity handling lost unacknowledged output")

        clock.advance(1)
        let finalCursor = completion["next"] as! Int
        let acknowledged = try poll(output, after: finalCursor)
        try require((acknowledged["events"] as? [[String: Any]])?.isEmpty == true, "Final output was not acknowledged")
        try reject("Request limit reached") { _ = try probe(root.path) }
        clock.advance(600)
        _ = try probe(root.path)
        try requireReclaimed(expired)
        try requireState(output, "succeeded")
        _ = try probe(root.path)
        try requireReclaimed(replacementReport)
        _ = try probe(root.path)
        try requireReclaimed(output)
        try requireState(blocked, "blocked")
        try requireState(running, "running")
        try require(core.requests.count == 500, "Reclamation exceeded the request limit")
        try require(!core.sessions.keys.contains(output["id"] as! String), "A reclaimed session stayed in memory")
        print("Finished history was reclaimed without losing pending approvals or unread output.")
    }
}
