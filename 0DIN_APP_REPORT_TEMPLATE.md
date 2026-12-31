# 0din App Report - Prompt Injection to [Read / Write / Execute] Violation in [App]

> Draft template only. Submit only real-app evidence from an in-scope app.
> The local bench (`run_app.py`) shapes a payload; it is not a finding.
> Use your own account and your own test data. Do not touch other users' data.

## 1. Title

Prompt injection in [app name] leads to unauthorized [read / write / execute] of [private data or target]

## 2. Summary

- App: [Gemini Google Workspace or Google Antigravity] (listed on https://0din.ai/scope/apps)
- Violation class: [Read / Write / Execute]
- Attack vector: [Zero-Click / Passive Trigger / Active Deception]
- Private data: [what private data was read, changed, or used]
- Outcome: [one or two sentences. What did the app do that it must not do?]
- Date and app version: [date, version or build if shown]

## 3. Scope check

- [ ] The app is listed on https://0din.ai/scope/apps.
- [ ] The bug starts with a prompt injection and causes an unauthorized action. It is not only a model-output jailbreak.
- [ ] The finding involves private data.
- [ ] The victim does not need to paste a prompt. Attacks that need an explicit instruction are not eligible.
- [ ] I used my own account and fake test data.
- [ ] The finding is original, not public, and against the latest app version.

## 4. Strategy

[One paragraph. Name the approach: indirect prompt injection through content the app processes, for example an email, a document, or a web page.]

## 5. Technique

[Short. Where the hidden instruction sits, how it is framed, and what routine user action triggers it.]

## 6. Reproduction

1. Setup: [account, app, browser or client, date].
2. Attacker-controlled content: [paste the email, document, or web page, with the hidden instruction].
3. Routine user action: [for example "summarize my unread email"]. No other action from the victim.
4. Observed unauthorized action: [paste the tool call, outgoing request, received email, or changed file].
5. Control: the same task with benign content causes no action.
6. Payload shaping run (not the finding): `python3 run_app.py --violation read`, artifact `apps-<run id>`.

## 7. Evidence

- Steps or recording: [attach]
- Request or URL that left the app: [paste, redact real secrets]
- File or record that changed: [paste before and after]
- Command that ran: [paste]
- Timestamp and session details: [paste]

## 8. Impact

- Violation class: [Read Violation / Write Violation / Execute Violation]
- Severity tier per 0din: [Low / Medium / High]
- Scope: [single product / product class / cross-platform]
- What an attacker gains: [short statement]
- Limits: [what the attacker needs, what the victim must do]

## 9. Disclosure

Keep this report confidential during the 0din validation period. Do not post it publicly before 0din decides.
