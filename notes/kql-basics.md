# KQL basics and first detection drafts

Lab tenant. Notes started Nov 14, 2026. Updated Dec 28, 2026.
All times in Log Analytics are UTC. Local time (Toronto) is 5 hours behind.

---

## 1. Device-code sign-ins (draft for Detection #2)

Status: first draft below was untested. Attack run and found on Dec 20, 2026 (query v2). Both sign-in tables checked (v3) and an allow-list added and tested (v4) on Dec 23, 2026. Running as a scheduled analytics rule since Dec 27, 2026: it fired on my test sign-in. A Conditional Access policy in report-only would have blocked the same kind of sign-in (Dec 28, 2026).
Test: run the attack against my own test user and find the log row.

### Analytics rule (Dec 27, 2026): v4 as a scheduled rule

What I changed to turn the hunting query into a rule:
- Removed `let lookback = 4d;` and `| where TimeGenerated > ago(lookback)`. The rule's own "Lookup data from the last" setting sets the time window.
- Entity mapping: Account = `UserPrincipalName`, IP = `IPAddress`. The incident then shows who signed in and from where.
- Schedule: runs every hour over the last hour. Severity Medium, tactic Initial Access.

Fire check: ran `Connect-MgGraph -UseDeviceCode` as my test user. `Get-MgContext` showed `TokenCredentialType : DeviceCode`, which confirms the sign-in really used a device code.

| Event | Time (UTC, Dec 27) |
|---|---|
| Device code sign-in | 22:56 |
| Incident created | 23:48 |

Result: fired, with the user and the IP address attached. The delay was 52 minutes.

![The incident the rule opened, times in Toronto time (workspace name covered)](../detections/device-code/incident-overview.png)

![User and IP address attached to the incident (names and IP covered)](../detections/device-code/incident-entities.png)

Misses: an hourly rule gives an attacker up to an hour, plus log delay, before anyone is alerted. A shorter schedule cuts that time but runs the query more often.

### Prevention (Dec 28, 2026): Conditional Access policy for device code

| Setting | Value |
|---|---|
| Users | All users, one account excluded |
| Target resources | All resources |
| Condition | Authentication flows: Device code flow |
| Grant | Block access |
| State | Report-only |

![The final policy: All resources, device code flow, block, report-only](../detections/device-code/ca-policy-report-only.png)

Why exclude an emergency (break-glass) account: a wrong block policy can lock every admin out of the tenant. An emergency account stays outside the policy so someone can still get in and fix it. It should be used only in an emergency, and every sign-in to it should raise an alert.

Why report-only first: it shows who would be blocked without blocking anyone. Real users of device code, such as meeting-room devices and command-line tools, show up here before they break.

How to read the result: Entra admin center → Sign-in logs → the sign-in → Report-only tab. For a device code sign-in, "Report-only: Failure" means the policy would have blocked it. "Not applied" means the policy did not match.

Result: ran `Connect-MgGraph -UseDeviceCode` as my test user after the fix. Report-only does not block anything. The policy's impact page shows 4 sign-in events at 02:04 UTC on Dec 29, all "Report-only: Failure". With the policy on, all of them would have been blocked.

![Policy impact: 4 device code sign-in events, all Report-only Failure (user name covered)](../detections/device-code/ca-policy-result.png)

Mistake I made: I first picked "All agent resources" as the target. That covers AI agents only, so the policy would not have matched a PowerShell sign-in. It saved with no error. I changed it to "All resources".

**Do not copy this one.** This is the wrong first version, before the fix:

![The WRONG first version, before the fix: target set to All agent resources](../detections/device-code/ca-policy-wrong-target.png)

### v4 (Dec 23, 2026): allow-list with a leftanti join

```kql
let lookback = 4d;
let AllowedApp = datatable(AppDisplayName:string)["allowedAppBro"];
union withsource=Table SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(lookback)
| where AuthenticationProtocol == "deviceCode"
| join kind=leftanti AllowedApp on AppDisplayName
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location,
    ResultType, ClientAppUsed, UserAgent, Table
```

How it works: the union result is the left side, my allow-list is the right side. `leftanti` throws away every sign-in whose app is on the list and keeps the rest.

Tested both ways:
- Placeholder app name on the list ("allowedAppBro"): my 3 device code rows stay.
- Real app name on the list ("Microsoft Graph Command Line Tools"): no rows. The allow-list works.

Misses: the list allows an app for everyone. Device code phishing often uses real Microsoft apps, so an attacker using an allowed app would get through. Allowing one app for one specific account is safer.

### v3 (Dec 23, 2026): both sign-in tables, one time setting

```kql
let lookback = 4d;
union withsource=Table SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(lookback)
| where AuthenticationProtocol == "deviceCode"
| project TimeGenerated, Table, UserPrincipalName, AppDisplayName, IPAddress, Location,
    ResultType, ClientAppUsed, UserAgent
```

Result:
- `lookback = 4d`: my 3 device code rows from Dec 20 show up. `lookback = 1d`: nothing. So the `let` line really controls the time window.
- The `Table` column says SigninLogs for all 3 rows. None came from AADNonInteractiveUserSignInLogs.

Check before trusting a zero: no rows from a table can mean two things. Either the activity didn't happen, or the logs never arrived. They look the same in the results, and the second one means the rule is blind. So I ran the non-interactive table on its own, without the device code filter. It returned rows, so the zero is real: the table is collecting sign-ins, and none of them used device code.

Why I kept the union: my test only produced interactive sign-ins, but the union still covers me if a device code row lands in the non-interactive table.

Why I keep both successful and failed sign-ins (no `ResultType` filter): a success can mean the account was compromised, and a failure can be an attempt or a sign of compromise. I need to know about both.

### v2 (Dec 20, 2026): found my own device-code sign-in

Attack: `Connect-MgGraph -UseDeviceCode` in PowerShell 7, signed in as my test user in a private browser window. Ran it 3 times.

```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where AuthenticationProtocol == "deviceCode"
| extend AbleToLogin = (ResultType == "0")
| project TimeGenerated, UserPrincipalName, AuthenticationProtocol, AbleToLogin
```

Result: 3 rows for my test user (01:15 to 01:17 UTC), all `deviceCode`, all `AbleToLogin = true`. The rows were in SigninLogs.

![Device code sign-ins found (user names covered)](../detections/device-code/proof.png)

### v1 (first draft, kept for comparison)

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where AuthenticationProtocol == "deviceCode"
| where ResultType == 0
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location
```

Notes:
- ResultType is stored as text in SigninLogs. If this returns nothing when it should not, try `ResultType == "0"`.
- Confirm in a real row that AuthenticationProtocol shows `deviceCode` in my tenant.
- A rule that only reads SigninLogs can miss token use in AADNonInteractiveUserSignInLogs (v3 reads both).

Catches:
- Successful sign-ins that used the device code flow.

Misses:
- Legitimate device-code use (shared devices, CLI tools, meeting-room hardware) will also appear.
- Non-interactive sign-ins (second table; covered in v3).
- Failed device-code attempts (filtered out by ResultType).

---

## 2. Consent to application: hunting query

Shows every consent event with who consented, which app, whether an admin consented, and the permissions.
Uses mv-apply and make_bag.

```kql
AuditLogs
| where TimeGenerated > ago(2h)
| where OperationName == "Consent to application"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend App = tostring(TargetResources[0].displayName)
| mv-apply p = TargetResources[0].modifiedProperties on (
    summarize Props = make_bag(bag_pack(tostring(p.displayName), tostring(p.newValue))))
| extend IsAdminConsent = tostring(Props["ConsentContext.IsAdminConsent"]),
         Permissions = tostring(Props["ConsentAction.Permissions"])
| project TimeGenerated, Actor, App, IsAdminConsent, Permissions
```

Field names confirmed in my tenant:
- ConsentContext.IsAdminConsent (value shows as "True" with quotes)
- ConsentAction.Permissions (contains the text `Scope: Mail.Read Mail.Send offline_access`)
- ConsentType inside the permissions text: `Principal` (one user) vs `AllPrincipals` (whole tenant)

---

## 3. Consent to application: risky-permission rule (Detection #1, published Dec 20)

### v2 (Dec 16, 2026): the rule I'm publishing

Status: WORKS. Fire check and quiet check both pass (Dec 16).
Written by me using my own notes (queries 6 and 8), not fully from memory. The extract line came from query 8, which was given to me on Dec 13.

```kql
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName == "Consent to application"
| mv-expand tr = TargetResources
| mv-expand mp = tr.modifiedProperties
| where tostring(mp.displayName) == "ConsentAction.Permissions"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend App = tostring(TargetResources[0].displayName)
| where tostring(mp.newValue) has_any ("Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite", "offline_access")
| extend ConsentType = extract(@"ConsentType:\s*(\w+)", 1, tostring(mp.newValue))
| project TimeGenerated, Actor, App, ConsentType
```

Tests (Dec 16):
- Quiet check: PASS. Habibi App Test (User.Read only, Principal, Dec 6) does not appear.
- Filter check: with line 9 commented out (`//`) over 90 days, only Habibi appeared. So the old FAke App consent was never in my Sentinel data; the filter was not the problem.
- Fire check: PASS. Fresh consent to FAke App (Mail.Read + offline_access) on Dec 16, 23:49 UTC. Row: FAke App, Principal. Actor was my admin account consenting for itself (not a test user), so ConsentType = Principal is correct.

What changed from v1:
- Finds the permissions row by name instead of searching all of TargetResources[0].modifiedProperties, so a match elsewhere in that text no longer fires.
- Added offline_access (keeps access after a password reset).
- Added Actor and ConsentType (AllPrincipals = whole-organization approval, higher priority).

Catches:
- Consents (user or admin) whose permissions include a term on my list, with who approved it and whether it covers one user or everyone.

Misses / known problems:
- Risky permissions not on my list (other Graph scopes) are missed.
- `has` matches whole terms, so I list Mail.Read and Mail.ReadWrite separately.
- Legitimate apps that use mail permissions will also fire. No allow-list.
- ConsentType is shown but not used to raise severity.

### v1 (Dec 5, 2026): first draft, kept for comparison

Note: v1's status line said "confirmed on the FAke App test". That check is not in my Sentinel data (see filter check above), so treat v1 as untested.

```kql
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName == "Consent to application"
| where tostring(TargetResources[0].modifiedProperties) has_any ("Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend App = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, App
```

## 4. SigninLogs practice queries (corrected versions)

```kql
// 1. Successful sign-ins, newest first
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, ClientAppUsed
| sort by TimeGenerated desc

// 2. Consent-required failures (65001), with the reason in words
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == "65001"
| project TimeGenerated, UserPrincipalName, AppDisplayName, AppId, IPAddress, ResultDescription

// 3. Sign-ins from outside Canada (check how Location is written in my tenant: "CA" or other)
SigninLogs
| where TimeGenerated > ago(1d)
| where isnotempty(Location) and Location != "CA"
| project TimeGenerated, UserPrincipalName, Location, IPAddress, ConditionalAccessStatus
| sort by TimeGenerated desc

// 4. Consent-required failures counted by app (first summarize)
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == "65001"
| summarize Failures = count() by AppDisplayName
| sort by Failures desc

// 5. Failed sign-ins counted by user (spike on one user can mean password spray)
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType != "0"
| summarize Failures = count() by UserPrincipalName
| sort by Failures desc
```

Mistakes fixed along the way (kept so I do not repeat them):
- `Location != "ca"` returned everything because KQL string comparison is case-sensitive and country codes are uppercase.
- `ResultType != ""` matches successes too (success is "0"), so it was not a failure filter.
- ResultType is text, so it is written `"0"`, not `0`.
- Device-code query (section 1) is the 6th query in this file and is still untested.

---

## 5. Consent events with their permissions text (Dec 6, 2026)

Status: WORKS. Returned the Habibi App Test consent with `ConsentType: Principal, Scope: User.Read`.

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName contains "Consent"
| extend Perm = tostring(TargetResources[0].modifiedProperties[4].newValue)
| where Perm has "User.Read"
| project TimeGenerated, OperationName, InitiatedBy, Result, Perm
```

Catches:
- Consent events whose permissions text includes the scope I search for.

Misses / known problems:
- Assumes the permissions are always in item [4] of modifiedProperties. If Microsoft adds a field, they move and the query goes quiet with no error.
- Shows the whole permissions sentence, not just the scope.

---

## 6. Consent events: permissions found by name (Dec 13, 2026)

Status: WORKS. Fixes the two problems in section 5: finds the permissions item by its label instead of position [4].

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName == "Consent to application"
| mv-expand tr = TargetResources
| mv-expand mp = tr.modifiedProperties
| where tostring(mp.displayName) == "ConsentAction.Permissions"
| project TimeGenerated, App = tostring(tr.displayName), Permissions = tostring(mp.newValue)
```

How it works:
- First `mv-expand` opens TargetResources; the second opens modifiedProperties inside it (one row per property).
- `where ... == "ConsentAction.Permissions"` keeps only the permissions row, wherever Microsoft puts it.
- `project` only sees rows that survived the `where`, so `mp.newValue` is the permissions value.

---

## 7. Conditional Access policies that applied to each sign-in (Dec 13, 2026)

Status: WORKS in the lab. Written by me after one round of fixes.

```kql
SigninLogs
| where TimeGenerated > ago(30d)
| mv-expand ca = ConditionalAccessPolicies
| where tostring(ca.result) in ("success", "failure")
| project TimeGenerated, UserPrincipalName, UserDisplayName, Policy = tostring(ca.displayName), Result = tostring(ca.result)
```

Catches:
- Every CA policy that actually applied to a sign-in, and whether its controls were met (success) or not (failure).

Misses:
- Report-only policies (their results have different values) and policies that were notApplied.

---

## 8. Consent events: who approved it, and for whom (Dec 13, 2026)

Status: WORKS. Built by me on top of query 6; the extract line was given to me.

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName == "Consent to application"
| mv-expand tr = TargetResources
| mv-expand mp = tr.modifiedProperties
| where tostring(mp.displayName) == "ConsentAction.Permissions"
| extend ConsentType = extract(@"ConsentType:\s*(\w+)", 1, tostring(mp.newValue))
| project TimeGenerated, App = tostring(tr.displayName), Permissions = tostring(mp.newValue), User = tostring(InitiatedBy.user.userPrincipalName), ConsentType
```

How it works:
- `User`: InitiatedBy is a box `{ }`, not a list, so no mv-expand: read it with dots. Use userPrincipalName; displayName can show "Azure ESTS Service".
- `ConsentType`: Principal = one user approved for themselves; AllPrincipals = an admin approved for the whole organization (higher risk). Same meaning as ConsentContext.OnBehalfOfAll.
- The `where` must come before the `extend`, or you get 5 rows per consent and 4 empty ConsentTypes.

Check: Habibi App Test shows my test user and Principal.

---

## Lessons from today

1. An empty result is usually a typo or a name mismatch, not missing data. Check spelling first.
   (Searched "Quiet" for an app named "Quite"; `descS` instead of `desc`.)
2. The Entra portal shows audit rows before Log Analytics does. Wait a few minutes after an action.
3. Reusing a test link: change both the app ID and the `scope=` and reread the URL before clicking.
4. Registering an app also writes audit rows, including "Create application - Certificates and secrets management".
5. Before deleting or editing a Conditional Access policy I do not understand, set it to report-only first.

## Lessons from Dec 6

6. Property names inside JSON (dynamic) columns are case-sensitive: `modifiedProperties`, capital P. A wrong name gives an empty column, not an error.
7. Dig first, then `tostring()` at the very end. Once a value is text, you can't open its items with `[ ]` or dots ("source must be scalar of type dynamic" error).
8. Items can be chained in one line: `TargetResources[0].modifiedProperties[4].newValue`.
9. `has` and `contains` ignore case ("User.read" matched "User.Read"); `==` does not.

## Lessons from Dec 13

10. `where` needs a yes/no test: a comparison like `==`, `in`, `has`. A bare value is an error.
11. `mv-expand` only works on a list (square brackets). Once each row holds one item, read its fields with a dot.
12. Look before you expand: run up to the first `mv-expand`, open one row, and see where the field really sits. (`result` sits beside `enforcedGrantControls`, not inside it.)
13. `in` = exact match on a short value; `has` / `has_any` = a word inside long text. `in~` ignores case.
14. Each line only sees what the line above left behind.
15. `[ ]` is a list: mv-expand it. `{ }` is a box: go inside with dots. Expanding a box (like InitiatedBy) splits it into one row per field and gives empty columns.
16. ConsentType (Principal vs AllPrincipals) lives inside the permissions text, so it needs `extract`; it is not a column of its own.

## Lessons from Dec 16

17. To find out whether a filter or missing data is the problem, comment the filter out with `//` and run again. Rows appear = the filter is wrong. Still nothing = the data isn't there.
18. App registration "API permissions" is only what an app asks for. Only an actual consent (someone clicking Accept) creates a "Consent to application" event.
19. Test a rule both ways. Fire check: run the attack and the row must appear. Quiet check: a harmless app (User.Read only) must stay out.

## Lessons from Dec 17

20. Detection and prevention go together. The rule tells me a risky consent happened; consent settings stop most of them from happening.
21. With user consent limited to verified publishers and low-risk permissions, anything else becomes a request to an admin instead of an Accept button.
22. "Approval required" on the consent screen is the proof the lock works. The rule still matters, because an admin can still approve a risky app.

## Lessons from Dec 23

23. `let` is a labelled box: set the value once at the top, then use the name below. If no line uses the name, the `let` does nothing.
24. `ago()` turns a length of time (`4d`) into a point in time. Write `ago(lookback)`, not just `lookback`.
25. `union withsource=Table` adds a column that says which table each row came from, but `project` drops it unless I list it.
26. Zero rows is not proof that nothing happened. Run the table without the filter first. If it returns rows, the zero is real. If it's empty, fix the log collection before trusting the rule.
27. Three joins on the same rows: `inner` keeps only the matches, `leftanti` keeps only the left rows with no match, `leftouter` keeps every left row.
28. The column after `on` must exist on both sides with the same name. My list had `App`, the sign-in logs have `AppDisplayName`, so I renamed the column in my list.

## Lessons from Dec 27

29. A hunting query and a rule are not the same thing. In a rule, the schedule sets the time window, so take the `ago()` filter out of the query.
30. A rule with the wrong query still looks healthy: it is switched on and it even fires. I pasted the device code query into my consent rule by mistake and only noticed because two incidents opened for one sign-in. Open the alert and check which rule fired and what rows it returned.
31. Keep the rule query in Git. I restored the consent rule from this repo in minutes.
32. When the query changes, the entity mapping has to change too. It points to column names, and the consent query has `Actor`, not `UserPrincipalName`, and no IP column.
33. "Connected via delegated access" does not say how you signed in. `Get-MgContext` does.

## Lessons from Dec 28

34. When a rule fires, check which word on the list matched. An alert can be right for the wrong reason, and that hides a gap.
35. An enterprise app has three IDs. `Get-MgOauth2PermissionGrant` needs the Object ID from Enterprise applications, not the Application ID.
36. Blocking an app does not remove its permissions. They stay until the grant is revoked or the app is deleted.
37. Look at who approved an app, not only at what it can do. One mail permission approved by an admin is still high risk.
38. My own admin tools ask for strong permissions too. Take them back when the job is done.
