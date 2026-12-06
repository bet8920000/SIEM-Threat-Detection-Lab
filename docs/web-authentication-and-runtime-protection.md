# Web Authentication and Runtime Protection

## Purpose and boundaries

This module extends the lab with defensive controls for application identity, sessions, browser-executed code, and bounded script or agent execution. It is a design and research plan, not a deployed authentication service or a claim of production protection. Test only with synthetic data and systems the operator owns or is explicitly authorized to assess.

Use established cryptographic protocols and maintained libraries. Do not invent authentication cryptography. Complexity-theory experiments may help prioritize policy evaluation or resource allocation, but they do not solve P vs NP and must not replace cryptographic mechanisms or authorization decisions. Execution monitoring can enforce time and resource limits, terminate a controlled process, and flag heuristics; it cannot decide in general whether an arbitrary program will halt [1].

A normal web application can set and inspect only cookies available to its own origin and applicable cookie scope. Browser same-origin and cookie rules prevent it from inspecting or deleting arbitrary cookies belonging to unrelated websites. Cookie flags and suspicious-value pattern matching are useful controls, not complete defenses against compromise [2] [3].

## Component boundaries

Keep the eventual implementation independently testable. The proposed boundaries are:

- `authentication`: MFA and WebAuthn/passkey ceremony integration, identity policy, and authorization decisions.
- `sessions`: secure session issuance, rotation, expiry, revocation, and audit events.
- `browser_policy`: cookie policy, CSRF checks, CSP configuration, integrity metadata, and Trusted Types policy where supported.
- `execution_monitor`: isolation and resource limits for processes controlled by the service; no arbitrary host or browser-process inspection.
- `threat_detection`: explainable correlation of authentication, session, policy, script, and network metadata.
- `response`: policy-mediated session/token revocation, containment requests, evidence retention, and incident reporting.

Keep enforcement at explicit policy-enforcement points. A detector may recommend an action; it must not claim that an action occurred until the enforcement component returns a verifiable outcome. Critical actions require authorization, an audit record, a defined rollback or recovery path, and human approval when impact warrants it.

## Incremental development phases

### Phase 1: Authentication design and threat model

Document principals, relying parties, trust boundaries, recovery paths, MFA requirements, account-enumeration risks, rate limits, and privileged actions. Prefer phishing-resistant public-key authentication with WebAuthn/passkeys where supported. Follow the WebAuthn ceremony and origin/relying-party checks; do not implement the protocol from scratch [4]. Use the current NIST Digital Identity Guidelines for assurance and authenticator lifecycle decisions [1].

Start with design review and synthetic positive and negative test cases. Do not build a full application before the identity model, recovery rules, and audit events have been reviewed.

### Phase 2: Session lifecycle

Issue session identifiers using a cryptographically secure random generator and store only what the application needs. Protect session state server-side. Rotate the identifier after authentication and privilege changes, expire it on the server after inactivity and at an absolute limit, and revoke it on logout, account recovery, or suspected compromise. Do not place session secrets in URLs, logs, browser storage, or plaintext configuration. Apply rate limits to authentication and recovery endpoints without creating denial-of-service-prone lockout behavior [2].

Set session cookies with `Secure`, `HttpOnly`, and an application-appropriate `SameSite` value. Use the narrowest practical host/domain and path scope and an appropriate lifetime. Cookie attributes reduce exposure but do not replace server-side authorization, session rotation, or revocation [2] [3].

### Phase 3: CSRF and cookie policy

Use framework-supported CSRF tokens or an equivalent validated request-bound mechanism for state-changing requests. Check origin or referer information as defense-in-depth where appropriate. `SameSite` is helpful but is not a universal substitute for CSRF defenses; account for cross-site workflows and browser behavior [5].

Build cookie inventory and policy tests for the application's own responses: expected names, scope, lifetime, flags, and issuance points. Alert on unexpected application cookie changes, duplicate or reused session identifiers, and suspicious request context. Enforce rejection only at a documented application boundary, then verify the response and record the outcome. Do not describe this as scanning all browser cookies.

### Phase 4: Script and content policy

Start with a restrictive Content Security Policy in report-only mode, inspect reports, then move to enforced policy after compatibility testing. Prefer nonce- or hash-based script authorization over broad host allowlists where feasible. Avoid unsafe inline execution and broad `unsafe-eval` allowances. CSP is a defense-in-depth control; it does not make unsafe application code safe [6].

Use Subresource Integrity for eligible externally hosted static resources and maintain integrity metadata as part of dependency updates [7]. Consider Trusted Types in supported browsers to constrain DOM injection sinks. Continue context-appropriate output encoding, input validation, safe templating, and dependency review; do not rely on pattern matching as the primary XSS defense [8].

### Phase 5: Bounded execution monitoring

Only run scripts or agents in a deliberately isolated environment under the operator's control. Apply least privilege, an explicit execution allowlist, network restrictions, wall-clock timeout, CPU and memory quotas, process-count and output limits, and a kill policy. Ensure the monitor can terminate only workloads it owns. Test resource exhaustion and termination using benign, controlled fixtures. Heuristic infinite-loop detection is a signal, not a proof about program termination [1].

### Phase 6: Explainable correlation

Represent user, authenticator, session, application, script/dependency, policy decision, and network metadata as typed graph entities and relations. Distinguish observed communication from authorized capability. Correlate multiple signals with time windows and preserve event provenance, rule/model version, confidence, and the path or evidence that triggered an alert. Use robust statistical baselines before machine learning; evaluate on versioned, labeled synthetic or authorized fixtures. A graph score or anomaly score is a triage signal, not proof of malicious intent.

### Phase 7: Policy-mediated response

Begin in dry-run mode. A response controller may propose rejecting a login, revoking an application session or token, or restricting a controlled workload. Apply each action only through an independently enforced authorization policy. Record requested action, decision, enforcement result, affected identifier, timestamp, approver where needed, and rollback/recovery reference. Verify the result before reporting that a threat was blocked. Preserve minimum necessary forensic evidence with access controls and retention limits.

## Validation plan

Use an isolated test environment, synthetic identities and cookies, benign scripts, and controlled malicious-behavior fixtures. Include positive and negative tests for WebAuthn ceremony validation, session fixation resistance, rotation and expiry, logout/revocation, CSRF rejection, cookie policy, CSP violations, SRI mismatch handling, Trusted Types behavior, sandbox quotas, termination, and policy-denied response actions.

Report the fixture version, test denominator, expected and actual enforcement outcome, and uncertainty. Measure authentication and inspection latency, detection precision and recall, false-positive and false-negative rates, resource consumption, session-revocation time, and response verification coverage. A passing synthetic test demonstrates only that the tested behavior worked in that configuration; it does not establish general security or regulatory compliance.

## Security and research guardrails

- Keep cryptographic authentication independent from experimental complexity or anomaly algorithms.
- Never claim to solve P vs NP or to decide whether arbitrary programs halt.
- Never claim universal browser-cookie visibility or protection of unrelated origins.
- Treat cookie attributes, allowlists, CSP, SRI, and pattern matching as layered controls with explicit scope and residual risk.
- Do not run network tests against third parties. Use isolated or explicitly authorized environments only.
- Do not claim a block, revocation, or containment unless enforcement was performed and its outcome verified.
- Develop one component at a time, document assumptions and dependencies, and write unit tests before integrating components.

## References

[1]: https://pages.nist.gov/800-63-4/sp800-63b.html "NIST SP 800-63B-4 Digital Identity Guidelines Authentication and Authenticator Management"
[2]: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html "OWASP Session Management Cheat Sheet"
[3]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies "MDN HTTP Cookies"
[4]: https://www.w3.org/TR/webauthn-3/ "W3C Web Authentication Level 3"
[5]: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html "OWASP Cross-Site Request Forgery Prevention Cheat Sheet"
[6]: https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP "MDN Content Security Policy"
[7]: https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity "MDN Subresource Integrity"
[8]: https://developer.mozilla.org/en-US/docs/Web/API/Trusted_Types_API "MDN Trusted Types API"
