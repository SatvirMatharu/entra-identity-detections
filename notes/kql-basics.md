# KQL notes: what I learned

Lab tenant. Notes started Nov 14, 2026. Updated Dec 28, 2026.
All times in Log Analytics are UTC. Local time (Toronto) is 5 hours behind.

The finished rules, proof, prevention and misses are on the detection pages. This file is how I got there: how the queries changed, my mistakes and the lessons.

- [Detection #1: risky app consent](../detections/consent-grant/)
- [Detection #2: device code sign-in](../detections/device-code/)

---

## 1. Practice queries on SigninLogs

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

---

## 2. How the consent rule grew

Final version: [Detection #1](../detections/consent-grant/).

**First try (Dec 6): read the permissions by position.**

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName contains "Consent"
| extend Perm = tostring(TargetResources[0].modifiedProperties[4].newValue)
| where Perm has "User.Read"
| project TimeGenerated, OperationName, InitiatedBy, Result, Perm
```

It worked, but it assumes the permissions are always in item [4]. If Microsoft adds a field, they move and the query goes quiet with no error.

**Better (Dec 13): find the permissions by name.**

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName == "Consent to application"
| mv-expand tr = TargetResources
| mv-expand mp = tr.modifiedProperties
| where tostring(mp.displayName) == "ConsentAction.Permissions"
| project TimeGenerated, App = tostring(tr.displayName), Permissions = tostring(mp.newValue)
```

The first `mv-expand` opens TargetResources. The second opens modifiedProperties inside it, one row per property. The `where` keeps the permissions row, wherever Microsoft puts it.

**What I added to turn it into the rule (Dec 13 to 28):**

- `Actor`: who approved it. InitiatedBy is a box, not a list, so I read it with dots. I use userPrincipalName because displayName can show "Azure ESTS Service".
- `ConsentType`: one user or the whole organization. The `extract` line was given to me. The `where` must come before it, or I get 5 rows per consent and 4 empty ConsentTypes.
- The risky permission list with `has_any`. `has` matches whole terms, so Mail.Read and Mail.ReadWrite are listed separately.
- `offline_access`, then two more permissions after I found a gap.

Another useful field in the same event: `ConsentContext.IsAdminConsent`. The value shows as "True" with quotes.

---

## 3. How the device code rule grew

Final version: [Detection #2](../detections/device-code/).

| Version | What changed | What I learned |
|---|---|---|
| v1 | SigninLogs only, successful sign-ins only | `ResultType` is text, so `"0"` is safer than `0` |
| v2 (Dec 20) | Kept failed sign-ins and showed success as its own column | Found my own 3 test sign-ins, all `deviceCode` |
| v3 (Dec 23) | Both sign-in tables with `union`, and one time setting with `let` | All 3 rows came from SigninLogs. With 4 days they show up, with 1 day they don't, so the `let` line really controls the window |
| v4 (Dec 23) | Allow-list with a `leftanti` join | Placeholder on the list: my 3 rows stay. Real app name on the list: no rows |
| Rule (Dec 27) | Removed the time filter and mapped the user and the IP address | The rule's own schedule sets the time window |

Checking a zero: no rows came from the non-interactive table. That can mean nothing happened, or that the logs never arrived. I ran the table on its own, without the device code filter, and it returned rows. So the zero is real. I kept the union in case a device code row lands there.

**My mistake with the Conditional Access policy:** I first picked "All agent resources" as the target. That covers AI agents only, so the policy would not have matched a PowerShell sign-in. It saved with no error. I changed it to "All resources".

**Do not copy this one.** This is the wrong first version, before the fix:

![The WRONG first version, before the fix: target set to All agent resources](../detections/device-code/ca-policy-wrong-target.png)

---

## 4. Conditional Access policies that applied to each sign-in (Dec 13)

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

## 5. Lessons

### First lessons

1. An empty result is usually a typo or a name mismatch, not missing data. Check spelling first.
   (Searched "Quiet" for an app named "Quite"; `descS` instead of `desc`.)
2. The Entra portal shows audit rows before Log Analytics does. Wait a few minutes after an action.
3. Reusing a test link: change both the app ID and the `scope=` and reread the URL before clicking.
4. Registering an app also writes audit rows, including "Create application - Certificates and secrets management".
5. Before deleting or editing a Conditional Access policy I do not understand, set it to report-only first.

### Lessons from Dec 6

6. Property names inside JSON (dynamic) columns are case-sensitive: `modifiedProperties`, capital P. A wrong name gives an empty column, not an error.
7. Dig first, then `tostring()` at the very end. Once a value is text, you can't open its items with `[ ]` or dots ("source must be scalar of type dynamic" error).
8. Items can be chained in one line: `TargetResources[0].modifiedProperties[4].newValue`.
9. `has` and `contains` ignore case ("User.read" matched "User.Read"); `==` does not.

### Lessons from Dec 13

10. `where` needs a yes/no test: a comparison like `==`, `in`, `has`. A bare value is an error.
11. `mv-expand` only works on a list (square brackets). Once each row holds one item, read its fields with a dot.
12. Look before you expand: run up to the first `mv-expand`, open one row, and see where the field really sits. (`result` sits beside `enforcedGrantControls`, not inside it.)
13. `in` = exact match on a short value; `has` / `has_any` = a word inside long text. `in~` ignores case.
14. Each line only sees what the line above left behind.
15. `[ ]` is a list: mv-expand it. `{ }` is a box: go inside with dots. Expanding a box (like InitiatedBy) splits it into one row per field and gives empty columns.
16. ConsentType (Principal vs AllPrincipals) lives inside the permissions text, so it needs `extract`; it is not a column of its own.

### Lessons from Dec 16

17. To find out whether a filter or missing data is the problem, comment the filter out with `//` and run again. Rows appear = the filter is wrong. Still nothing = the data isn't there.
18. App registration "API permissions" is only what an app asks for. Only an actual consent (someone clicking Accept) creates a "Consent to application" event.
19. Test a rule both ways. Fire check: run the attack and the row must appear. Quiet check: a harmless app (User.Read only) must stay out.

### Lessons from Dec 17

20. Detection and prevention go together. The rule tells me a risky consent happened; consent settings stop most of them from happening.
21. With user consent limited to verified publishers and low-risk permissions, anything else becomes a request to an admin instead of an Accept button.
22. "Approval required" on the consent screen is the proof the lock works. The rule still matters, because an admin can still approve a risky app.

### Lessons from Dec 23

23. `let` is a labelled box: set the value once at the top, then use the name below. If no line uses the name, the `let` does nothing.
24. `ago()` turns a length of time (`4d`) into a point in time. Write `ago(lookback)`, not just `lookback`.
25. `union withsource=Table` adds a column that says which table each row came from, but `project` drops it unless I list it.
26. Zero rows is not proof that nothing happened. Run the table without the filter first. If it returns rows, the zero is real. If it's empty, fix the log collection before trusting the rule.
27. Three joins on the same rows: `inner` keeps only the matches, `leftanti` keeps only the left rows with no match, `leftouter` keeps every left row.
28. The column after `on` must exist on both sides with the same name. My list had `App`, the sign-in logs have `AppDisplayName`, so I renamed the column in my list.

### Lessons from Dec 27

29. A hunting query and a rule are not the same thing. In a rule, the schedule sets the time window, so take the `ago()` filter out of the query.
30. A rule with the wrong query still looks healthy: it is switched on and it even fires. I pasted the device code query into my consent rule by mistake and only noticed because two incidents opened for one sign-in. Open the alert and check which rule fired and what rows it returned.
31. Keep the rule query in Git. I restored the consent rule from this repo in minutes.
32. When the query changes, the entity mapping has to change too. It points to column names, and the consent query has `Actor`, not `UserPrincipalName`, and no IP column.
33. "Connected via delegated access" does not say how you signed in. `Get-MgContext` does.

### Lessons from Dec 28

34. When a rule fires, check which word on the list matched. An alert can be right for the wrong reason, and that hides a gap.
35. An enterprise app has three IDs. `Get-MgOauth2PermissionGrant` needs the Object ID from Enterprise applications, not the Application ID.
36. Blocking an app does not remove its permissions. They stay until the grant is revoked or the app is deleted.
37. Look at who approved an app, not only at what it can do. One mail permission approved by an admin is still high risk.
38. My own admin tools ask for strong permissions too. Take them back when the job is done.
