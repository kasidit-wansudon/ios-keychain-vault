import Foundation
import LocalAuthentication
import os

/// One Face ID, Touch ID or passcode prompt, and the permission that comes out of it.
protocol Permission: Sendable {
    /// Handed to the keychain, so that the system does not ask a second time.
    var context: LAContext { get }
    func ask(for protection: Protection, reason: String) async throws
    /// Closes a prompt that is still open and makes the permission worthless.
    func revoke()
}

/// `LAContext` may be used from any thread, but is not marked as Sendable.
struct SystemPermission: Permission, @unchecked Sendable {
    let context = LAContext()

    func ask(for protection: Protection, reason: String) async throws {
        let policy: LAPolicy = protection == .currentBiometry ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
        // The keychain does not accept the passcode for such an item, so do not offer it.
        if protection == .currentBiometry { context.localizedFallbackTitle = "" }
        _ = try await context.evaluatePolicy(policy, localizedReason: reason)
    }

    func revoke() { context.invalidate() }
}

/// Decides when the person is asked, and forgets every permission the moment the vault is locked.
///
/// `lock()` is synchronous. The app may be suspended right after "did enter background"; an
/// asynchronous lock could then run only after the app is back and somebody has already read a value.
final class Gatekeeper: Sendable {
    private struct Grant {
        let permission: any Permission
        let expires: ContinuousClock.Instant
    }

    private struct Prompt {
        let id = UUID()
        let protection: Protection
        let permission: any Permission
        let task: Task<Void, any Error>
    }

    private struct State {
        var grants: [Protection: Grant] = [:]
        var prompt: Prompt?
        var period = 0
    }

    /// A permission and the period between two locks that it belongs to.
    struct Pass {
        let context: LAContext
        fileprivate let period: Int
    }

    private let state = OSAllocatedUnfairLock(uncheckedState: State())
    private let duration: Duration
    private let makePermission: @Sendable () -> any Permission
    /// The continuous clock also runs while the device sleeps; the suspending one would stretch the time.
    private let now: @Sendable () -> ContinuousClock.Instant

    init(duration: Duration, makePermission: @escaping @Sendable () -> any Permission = { SystemPermission() },
         now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.duration = duration
        self.makePermission = makePermission
        self.now = now
    }

    func lock() {
        let revoked: [any Permission] = state.withLockUnchecked { state in
            defer { state = State(period: state.period + 1) }
            return state.grants.values.map(\.permission) + (state.prompt.map { [$0.permission] } ?? [])
        }
        revoked.forEach { $0.revoke() }
    }

    var isLocked: Bool {
        let now = now()
        return state.withLockUnchecked { !$0.grants.values.contains { now < $0.expires } }
    }

    func isValid(_ pass: Pass) -> Bool { state.withLockUnchecked { $0.period == pass.period } }

    /// Returns at once while an earlier permission is still good. Callers that come during a prompt share its result.
    func open(for protection: Protection, reason: String) async throws -> Pass {
        let period = state.withLockUnchecked { $0.period }
        var permission: (any Permission)?
        while true {
            try Task.checkCancellation()
            let now = now(), made = permission
            enum Step { case pass(Pass), join(Prompt), wait(Prompt), make }
            let step: Step = try state.withLockUnchecked { state in
                guard state.period == period else { throw VaultError.locked }
                if let grant = state.grants[protection], now < grant.expires {
                    return .pass(Pass(context: grant.permission.context, period: period))
                }
                // The system shows one prompt at a time; a different one has to wait for its turn.
                if let prompt = state.prompt { return prompt.protection == protection ? .join(prompt) : .wait(prompt) }
                guard let permission = made else { return .make }
                // Not a child task: others may be waiting for the same prompt when this caller is cancelled.
                let task = Task { try await permission.ask(for: protection, reason: reason) }
                let prompt = Prompt(protection: protection, permission: permission, task: task)
                state.prompt = prompt
                return .join(prompt)
            }
            switch step {
            case .pass(let pass): return pass
            case .wait(let prompt): await finish(prompt)
            // Outside of the critical section: making an LAContext waits for a system service, and `lock()`,
            // which often runs on the main thread, must not have to wait for that.
            case .make: permission = makePermission()
            case .join(let prompt):
                await finish(prompt)
                guard state.withLockUnchecked({ $0.period }) == period else { throw VaultError.locked }
                do { try await prompt.task.value } catch { throw VaultError(error) }
                return Pass(context: prompt.permission.context, period: period)
            }
        }
    }

    private func finish(_ prompt: Prompt) async {
        let result = await prompt.task.result
        let now = now()
        state.withLockUnchecked { state in
            guard state.prompt?.id == prompt.id else { return }   // locked, or another waiter was faster
            state.prompt = nil
            if case .success = result, duration > .zero {
                state.grants[prompt.protection] = Grant(permission: prompt.permission, expires: now + duration)
            }
        }
    }
}
